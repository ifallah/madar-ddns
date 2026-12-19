/*
 * Copyright (C) 2026 Madar DDNS Contributors
 * SPDX-License-Identifier: GPL-3.0-only
 */
"use strict";
const fs = require("node:fs"),
  http = require("node:http"),
  c = require("node:crypto"),
  net = require("node:net");
const { DatabaseSync } = require("node:sqlite"),
  { domainToASCII } = require("node:url");
process.umask(0o077);
const dir = process.env.DATA_DIR || "/data/private";
fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
function publicV4(s) {
  if (net.isIP(s) !== 4) return false;
  const [a, b, d] = s.split(".").map(Number);
  return (
    a > 0 &&
    a < 224 &&
    a !== 10 &&
    a !== 127 &&
    !(a === 100 && b >= 64 && b <= 127) &&
    !(a === 169 && b === 254) &&
    !(a === 172 && b >= 16 && b <= 31) &&
    !(a === 192 && (b === 168 || (b === 0 && (d === 0 || d === 2)) || (b === 88 && d === 99))) &&
    !(a === 198 && (b === 18 || b === 19 || (b === 51 && d === 100))) &&
    !(a === 203 && b === 0 && d === 113)
  );
}

// The root process only handles bounded ICMP requests. The web worker runs under UID 1000.
function listener() {
  const { spawn, execFile } = require("node:child_process");
  const worker = spawn(process.execPath, [__filename], {
    uid: 1000,
    gid: 1000,
    stdio: ["ignore", "inherit", "inherit", "ipc"],
  });
  let count = 0;
  worker.on("message", (m) => {
    if (
      !m ||
      typeof m.addr !== "string" ||
      (!publicV4(m.addr) &&
        !Object.values(require("node:os").networkInterfaces())
          .flat()
          .some((x) => x.family === "IPv4" && !x.internal && x.address === m.addr)) ||
      count >= 3
    )
      return;
    count++;
    execFile(
      "/bin/busybox",
      ["ping", "-c", "2", "-W", "2", "-w", "5", m.addr],
      { timeout: 5700, maxBuffer: 8192 },
      (err, out, stderr) => {
        count--;
        const times = [...out.matchAll(/time[=<]([\d.]+)\s*ms/g)].map((v) => Number(v[1]));
        const result = times.length
          ? {
              state: "reply",
              ms: Math.round((times.reduce((a, b) => a + b, 0) * 10) / times.length) / 10,
              count: times.length,
            }
          : { state: stderr || err?.code === "ENOENT" ? "unsupported" : "noReply" };
        if (worker.connected) worker.send({ id: m.id, result });
      },
    );
  });
  for (const signal of ["SIGTERM", "SIGINT"]) process.on(signal, () => worker.kill(signal));
  worker.on("exit", (code) => process.exit(code ?? 1));
}

if (process.getuid?.() === 0) {
  fs.chownSync(dir, 1000, 1000);
  process.setgroups([]);
  listener();
} else {
  const db = new DatabaseSync(dir + "/madar.db");
  db.exec(
    `
    PRAGMA foreign_keys=ON;
    PRAGMA journal_mode=WAL;
    
    CREATE TABLE IF NOT EXISTS admin(
      id INTEGER PRIMARY KEY CHECK(id=1),
       salt TEXT,
       hash TEXT
    );
    
    CREATE TABLE IF NOT EXISTS keys(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      label TEXT UNIQUE,
      secret TEXT
    );
    
    CREATE TABLE IF NOT EXISTS domains(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT UNIQUE,
      k INTEGER REFERENCES keys(id),
      minutes INTEGER,
      mode TEXT,
      enabled INTEGER DEFAULT 1,
      due INTEGER DEFAULT 0,
      last INTEGER DEFAULT 0,
      ip TEXT DEFAULT '',
      status TEXT DEFAULT 'wait',
      msg TEXT DEFAULT '',
      rev INTEGER DEFAULT 1
    );
    
    CREATE TABLE IF NOT EXISTS logs(
      id INTEGER PRIMARY KEY,
      at INTEGER,
      name TEXT,
      status TEXT,
      msg TEXT
    );
    `,
  );
  const get = (sql, ...args) => db.prepare(sql).get(...args),
    all = (sql, ...args) => db.prepare(sql).all(...args),
    run = (sql, ...args) => db.prepare(sql).run(...args);
  const rand = () => c.randomBytes(32).toString("hex");
  const file = dir + "/master.key";
  if (!fs.existsSync(file)) {
    if (get("SELECT id FROM keys LIMIT 1")) throw Error("Missing master.key");
    fs.writeFileSync(file, c.randomBytes(32), { flag: "wx", mode: 0o600 });
  }
  const master = fs.readFileSync(file);

  // AES-GCM protects stored credentials. Back up the database and master key together.
  function seal(s) {
    const iv = c.randomBytes(12),
      cipher = c.createCipheriv("aes-256-gcm", master, iv);
    const data = Buffer.concat([cipher.update(s, "utf8"), cipher.final()]);
    return Buffer.concat([iv, cipher.getAuthTag(), data]).toString("base64");
  }
  function open(s) {
    const a = Buffer.from(s, "base64"),
      dec = c.createDecipheriv("aes-256-gcm", master, a.subarray(0, 12));
    dec.setAuthTag(a.subarray(12, 28));
    return Buffer.concat([dec.update(a.subarray(28)), dec.final()]).toString();
  }
  class Notice extends Error {}
  function check(ok, msg) {
    if (!ok) throw new Notice(msg);
  }
  const now = () => Math.floor(Date.now() / 1000);
  const clean = (v) => (typeof v === "string" ? v.trim() : "");
  function domain(v) {
    const raw = clean(v).toLowerCase().replace(/\.$/, "");
    check(!/[\s\/\\:%@?#\[\]]/.test(raw), "اكتب اسم النطاق فقط دون رابط أو مسار");
    const n = domainToASCII(raw);
    check(
      n.length <= 253 &&
        !net.isIP(n) &&
        n.includes(".") &&
        n.split(".").every((x) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(x)),
      "تحقّق من اسم النطاق",
    );
    return n;
  }
  function normalize(s) {
    const key = clean(s)
      .replace(/^['"]|['"]$/g, "")
      .replace(/^(?:authorization:\s*)?bearer\s+|^x-auth-key:\s*/i, "")
      .trim();
    check(/^[A-Za-z0-9_-]{15,512}$/.test(key), "keyFormat");
    return key;
  }
  function kind(key) {
    if (/^cfk_|^[a-f0-9]{37}$/i.test(key)) return "global";
    if (/^(cfut_|cfat_)/.test(key) || key.length === 40) return "token";
    return "unknown";
  }
  function saved(row) {
    const raw = open(row.secret);
    if (raw.startsWith("{")) return JSON.parse(raw);
    return { key: raw, email: kind(raw) === "token" ? "" : row.label };
  }
  function keyId(b) {
    if (b.key === "new") {
      const { key, email } = b.verified;
      for (const r of all("SELECT * FROM keys")) {
        const existing = saved(r);
        if (existing.key === key && existing.email === email) return r.id;
      }
      const label = clean(b.alias) || email || "Token · " + b.firstZone;
      check(label.length <= 320, "invalid");
      let title = label,
        i = 2;
      while (get("SELECT id FROM keys WHERE label=?", title)) title = label + " (" + i++ + ")";
      return run(
        "INSERT INTO keys(label,secret) VALUES(?,?)",
        title,
        seal(JSON.stringify({ key, email })),
      ).lastInsertRowid;
    }
    const k = Number(b.key);
    check(Number.isSafeInteger(k) && get("SELECT id FROM keys WHERE id=?", k), "choose");
    return k;
  }

  let ip = "",
    ipAt = 0,
    ipError = "",
    working = false;
  const busy = new Set();
  async function request(url, opts = {}) {
    return fetch(url, { ...opts, redirect: "error", signal: AbortSignal.timeout(12000) });
  }
  db.exec("CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value TEXT NOT NULL)");
  let source = get("SELECT value FROM settings WHERE name='source'")?.value || "public";
  if (!all("PRAGMA table_info(domains)").some((col) => col.name === "source")) {
    db.exec("BEGIN");
    try {
      db.exec("ALTER TABLE domains ADD COLUMN source TEXT NOT NULL DEFAULT 'public'");
      run("UPDATE domains SET source=?", source);
      db.exec("COMMIT");
    } catch (err) {
      db.exec("ROLLBACK");
      throw err;
    }
  }
  function selectedSource(b) {
    const value =
      b.source ??
      (b.id ? get("SELECT source FROM domains WHERE id=?", Number(b.id))?.source : null) ??
      "public";
    const result = normalizeSource(value);
    check(result !== "dns:" + b.name, "selfSource");
    return result;
  }
  async function subdomains(b) {
    const name = domain(b.zone);
    const { key, email } = b.verified;
    const zones = await cloud(email, key, "?name=" + name + "&per_page=5");
    check(
      zones.length === 1 && zones[0].name === name && zones[0].status === "active",
      "zoneMissing",
    );
    const found = new Map();
    for (const type of ["A", "CNAME"]) {
      for (let page = 1; ; page++) {
        const j = await cloud(
          email,
          key,
          "/" + zones[0].id + "/dns_records?type=" + type + "&per_page=100&page=" + page,
          "GET",
          null,
          true,
        );
        check(Array.isArray(j.result), "cfOffline");
        for (const record of j.result) {
          if (
            record.type !== type ||
            !record.name?.endsWith("." + name) ||
            record.name.includes("*")
          )
            continue;
          try {
            const n = domain(record.name);
            found.set(n, { name: n, type });
          } catch {}
        }
        if (!j.result.length || page >= Number(j.result_info?.total_pages || 1)) break;
      }
    }
    return { items: [...found.values()].sort((a, b) => a.name.localeCompare(b.name)) };
  }

  function interfaces() {
    const networks = [];
    for (const [name, items] of Object.entries(require("node:os").networkInterfaces())) {
      const entry = items.find(
        (x) => !x.internal && x.family === "IPv4" && !x.address.startsWith("169.254."),
      );
      if (entry) networks.push({ name, addr: entry.address });
    }
    return networks;
  }
  function localIP(name) {
    const addr = interfaces().find((x) => x.name === name)?.addr;
    check(addr, "missingInterface");
    return addr;
  }
  function manual(value) {
    const v = clean(value);
    check(
      net.isIP(v) === 4 && (publicV4(v) || /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(v)),
      "invalidIP",
    );
    return v;
  }
  function independent(name) {
    check(!get("SELECT id FROM domains WHERE name=?", name), "selfSource");
  }
  function canPublish(name) {
    check(!get("SELECT id FROM domains WHERE source=?", "dns:" + name), "selfSource");
  }
  function normalizeSource(value) {
    const v = clean(value);
    if (v.startsWith("ip:")) return "ip:" + manual(v.slice(3));
    if (v.startsWith("dns:")) {
      const name = domain(v.slice(4));
      independent(name);
      return "dns:" + name;
    }
    if (v !== "public") localIP(v);
    return v;
  }
  async function lookupTarget(name) {
    const resolver = new (require("node:dns").promises.Resolver)({ timeout: 2500, tries: 2 });
    const answers = await resolver.resolve4(name + ".").catch(() => []);
    const ips = [...new Set(answers)];
    check(ips.length > 0, "noAddress");
    check(ips.length === 1, "ambiguousIP");
    check(publicV4(ips[0]), "notPublic");
    return ips[0];
  }
  async function address(value = source) {
    if (value === "public") return publicAddress();
    if (value.startsWith("ip:")) return manual(value.slice(3));
    if (value.startsWith("dns:")) {
      const name = value.slice(4);
      independent(name);
      return lookupTarget(name);
    }
    return localIP(value);
  }
  async function network(b, sid) {
    if (b.action === "sources")
      return { source, items: [{ name: "public", addr: ip }, ...interfaces()] };
    const chosen = normalizeSource(b.source);
    const addr = await address(chosen);
    if (b.action === "oneSource") {
      const id = Number(b.id);
      check(
        b.confirm === true &&
          sessions.get(sid) > now() &&
          addr === b.addr &&
          normalizeSource(chosen) === chosen,
        "recheck",
      );
      check(!busy.has(id) && !repairs.has(id), "retrySoon");
      const update = run(
        "UPDATE domains SET source=?,rev=rev+1,due=0,status='wait',msg='' WHERE id=? AND rev=? AND source=?",
        chosen,
        id,
        b.rev,
        b.previous,
      );
      check(update.changes === 1, "recheck");
      setImmediate(schedule);
      return { ok: true };
    }
    if (b.action === "previewSource") return { addr, source: chosen, private: !publicV4(addr) };
    check(
      b.confirm === true &&
        sessions.get(sid) > now() &&
        b.addr === addr &&
        b.previous === source &&
        normalizeSource(chosen) === chosen,
      "recheck",
    );
    check(!working && !repairs.size, "retrySoon");
    db.exec("BEGIN");
    try {
      run(
        "INSERT INTO settings(name,value) VALUES('source',?) ON CONFLICT(name) DO UPDATE SET value=excluded.value",
        chosen,
      );
      run(
        "UPDATE domains SET source=?,rev=rev+1,due=0,status='wait',msg='' WHERE enabled=1",
        chosen,
      );
      db.exec("COMMIT");
    } catch (e) {
      db.exec("ROLLBACK");
      throw e;
    }
    source = chosen;
    setImmediate(schedule);
    return { ok: true };
  }

  async function publicAddress() {
    for (const url of ["https://api.ipify.org", "https://ipv4.icanhazip.com"]) {
      try {
        const r = await request(url);
        if (r.ok) {
          const s = (await r.text()).trim();
          if (publicV4(s)) return s;
        }
      } catch {}
    }
    throw new Notice("تعذّر جلب عنوان IPv4 العام. لم يتغيّر السجل");
  }
  function current(d) {
    return get("SELECT id FROM domains WHERE id=? AND rev=? AND enabled=1", d.id, d.rev);
  }
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const cooldown = new Map();

  // Shared Cloudflare client for token and global key authentication.
  async function cloud(email, key, path, method = "GET", body, meta = false) {
    const auth = email
      ? { "X-Auth-Email": email, "X-Auth-Key": key }
      : { Authorization: "Bearer " + key };
    const fingerprint = c.createHash("sha256").update(key).digest("hex");
    const rate = "تم بلوغ حد الطلبات لدى Cloudflare. ستتم المحاولة في الموعد التالي";
    for (let attempt = 0; attempt < 3; attempt++) {
      check(!(cooldown.get(fingerprint) > now()), rate);
      let r;
      try {
        r = await request("https://api.cloudflare.com/client/v4/zones" + path, {
          method,
          headers: { ...auth, "Content-Type": "application/json" },
          body: body ? JSON.stringify(body) : undefined,
        });
      } catch {}
      if (!r || r.status >= 500 || r.status === 408) {
        if (method === "GET" && attempt < 2) {
          await sleep(400 * 2 ** attempt);
          continue;
        }
        throw new Notice("cfOffline");
      }
      if (r.status === 429) {
        for (const [k, v] of cooldown) if (v <= now()) cooldown.delete(k);
        cooldown.set(fingerprint, now() + Math.max(1, Number(r.headers.get("retry-after")) || 60));
        throw new Notice(rate);
      }
      if (
        method === "GET" &&
        r.status === 404 &&
        path.endsWith("/rulesets/phases/http_request_dynamic_redirect/entrypoint")
      )
        return null;
      if (method === "DELETE" && r.status === 204) return true;
      const j = await r.json().catch(() => null);
      if (
        path.includes("/rulesets") &&
        ([401, 403].includes(r.status) ||
          j?.errors?.some((x) => [10000, 9109].includes(Number(x.code))))
      )
        throw new Notice("ruleDenied");
      const codes = (j?.errors || [])
        .flatMap((e) => [e, ...(e.error_chain || [])])
        .map((e) => Number(e.code));
      if (codes.includes(6102) && codes.includes(6103)) throw new Notice("cfBoth");
      if (codes.includes(6102)) throw new Notice("cfEmail");
      if (codes.includes(6103)) throw new Notice("cfKey");
      if (
        [401, 403].includes(r.status) ||
        codes.some((x) => [6003, 10000, 9109, 9106, 10001].includes(x))
      ) {
        if (path.includes("/dns_records"))
          throw new Notice(method === "GET" ? "dnsRead" : "dnsEdit");
        throw new Notice(email ? "denied" : "tokenDenied");
      }
      check(r.ok && j?.success === true, "رفض Cloudflare الطلب · " + (codes[0] || r.status));
      return meta ? j : j.result;
    }
  }
  async function discover(b, full) {
    let key,
      email = "",
      type;
    if (b.key === "new" || b.action === "rotate") {
      key = normalize(b.apiKey);
      type = kind(key);
      if (type === "global" || (type === "unknown" && clean(b.email))) {
        email = clean(b.email).toLowerCase();
        check(email, "needEmail");
        check(/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) && email.length <= 254, "emailInvalid");
      }
    } else {
      const row = get("SELECT * FROM keys WHERE id=?", Number(b.key));
      check(row, "choose");
      ({ key, email } = saved(row));
      type = email ? "global" : "token";
      b.snapshot = row.secret;
    }
    const zones = [];
    let page = 1;
    for (;;) {
      let j;
      try {
        j = await cloud(email, key, "?per_page=50&page=" + page, "GET", null, true);
      } catch (e) {
        if (e.message === "tokenDenied" && type === "unknown" && !email)
          throw new Notice("needEmail");
        throw e;
      }
      check(Array.isArray(j.result), "cfOffline");
      for (const zone of j.result)
        zones.push({ name: zone.name, active: zone.status === "active" });
      if (!full || !j.result.length || page >= Number(j.result_info?.total_pages || 1)) break;
      page++;
    }
    check(zones.length, "emptyZones");
    b.verified = { key, email };
    b.firstZone = zones[0].name;
    return {
      kind: email ? "global" : "token",
      zones: zones.sort((a, b) => a.name.localeCompare(b.name)),
    };
  }
  async function resolveRecord(api, name, allowAlias = false) {
    const parts = name.split(".");
    let zone;
    for (let i = 0; i < parts.length - 1; i++) {
      const candidate = parts.slice(i).join("."),
        zones = await api("?name=" + candidate + "&per_page=5");
      if (!zones.length) continue;
      check(
        zones.length === 1 && zones[0].name === candidate && zones[0].status === "active",
        "منطقة Cloudflare غير نشطة أو غير فريدة",
      );
      zone = zones[0].id;
      break;
    }
    check(zone, "zoneMissing");
    const path = "/" + zone + "/dns_records",
      query = "&name=" + name + "&per_page=2";
    const rows = await api(path + "?type=A" + query);
    check(Array.isArray(rows) && rows.length <= 1, "يوجد أكثر من سجل A. أُوقف التعديل لحمايتها");
    if (!rows.length) {
      const aliases = await api(path + "?type=CNAME" + query);
      if (allowAlias && Array.isArray(aliases) && aliases.length === 1)
        return { path, rows, alias: aliases[0] };
      check(Array.isArray(aliases) && !aliases.length, "يوجد سجل CNAME بنفس الاسم. لم يتم تغييره");
    } else
      check(
        rows[0].type === "A" && rows[0].name === name && rows[0].id,
        "السجل المسترجع غير مطابق",
      );
    return { path, rows };
  }
  async function preflight(b) {
    canPublish(domain(b.name));
    const { email, key } = b.verified;
    const api = (path) => cloud(email, key, path);
    const { rows, alias } = await resolveRecord(api, domain(b.name), true);
    if (alias) return { record: "conflict" };
    return { record: rows.length ? "existing" : "missing" };
  }
  function icmp(addr) {
    return new Promise((resolve) => {
      if (!process.send || !process.connected) return resolve({ state: "unsupported" });
      const id = rand();
      function finish(v) {
        clearTimeout(timeout);
        process.off("message", receive);
        resolve(v);
      }
      function receive(m) {
        if (m?.id === id) finish(m.result);
      }
      const timeout = setTimeout(() => finish({ state: "unsupported" }), 6500);
      process.on("message", receive);
      process.send({ id, addr }, (err) => {
        if (err) finish({ state: "unsupported" });
      });
    });
  }
  function httpsTest(name, addr, port) {
    const tls = require("node:tls");
    return new Promise((resolve) => {
      const begin = Date.now();
      const sock = tls.connect({ host: addr, port, servername: name, rejectUnauthorized: true });
      const timeout = setTimeout(() => finish("tlsFail"), 5000);
      function finish(state) {
        clearTimeout(timeout);
        sock.destroy();
        resolve({ state, ms: Date.now() - begin });
      }
      sock.once("secureConnect", () => finish("tlsOk"));
      sock.once("error", (e) =>
        finish(/CERT|SELF_SIGNED|ISSUER/.test(e.code || "") ? "cert" : "tlsFail"),
      );
    });
  }
  let probes = 0;
  async function diagnose(id, port = 443) {
    check(Number.isInteger(port) && port > 0 && port <= 65535, "invalid");
    const d = get(
      "SELECT d.name,d.source,k.secret,k.label FROM domains d JOIN keys k ON d.k=k.id WHERE d.id=?",
      Number(id),
    );
    check(d, "invalid");
    check(probes < 3, "busy");
    probes++;
    try {
      const { key, email } = saved(d);
      const resolver = new (require("node:dns").promises.Resolver)({ timeout: 2000, tries: 2 });
      const testedSource = d.source;
      const [addr, answers, record] = await Promise.all([
        address(testedSource).catch(() => null),
        resolver.resolve4(d.name).catch(() => []),
        resolveRecord((path) => cloud(email, key, path), d.name)
          .then((r) => r.rows[0] || null)
          .catch((e) => ({ error: e instanceof Notice ? e.message : "cfOffline" })),
      ]);
      const origin = record?.content || "",
        proxied = !!record?.proxied;
      const match = addr && origin === addr;
      const result = {
        name: d.name,
        port,
        addr,
        answers,
        origin,
        proxied,
        cf:
          record?.error ||
          (!origin ? "absent" : !addr ? "cfOffline" : match ? "matches" : "different"),
        dns: !answers.length
          ? "dnsFail"
          : proxied
            ? "proxy"
            : !addr
              ? "cfOffline"
              : answers.includes(addr)
                ? "matches"
                : "different",
      };
      if (!match) return result;
      if (!interfaces().some((x) => x.addr === addr) && testedSource !== "public") {
        if (!publicV4(addr) || addr !== (await publicAddress().catch(() => null)))
          return { ...result, remote: true };
      }
      [result.ping, result.tls] = await Promise.all([icmp(addr), httpsTest(d.name, addr, port)]);
      return result;
    } finally {
      probes--;
    }
  }

  async function sync(d, addr) {
    const { key, email } = saved(d);
    async function api(path, method = "GET", body) {
      check(current(d), "تم تغيير الإعدادات");
      return cloud(email, key, path, method, body);
    }
    const { path, rows } = await resolveRecord(api, d.name);
    let result;
    if (!rows.length) {
      const secure = httpsState(d.name) === "on";
      check(!secure || publicV4(addr), "privateProxy");
      result = await api(path, "POST", {
        type: "A",
        name: d.name,
        content: addr,
        ttl: 1,
        proxied: secure,
      });
    } else {
      const row = rows[0];
      check(row.type === "A" && row.name === d.name && row.id, "السجل المسترجع غير مطابق");
      proxySeen(d, row);
      check(publicV4(addr) || !row.proxied, "privateProxy");
      if (httpsState(d.name) === "on" && !row.proxied) {
        rememberRedirect(d.name, "pending");
        throw new Notice("proxyLost");
      }
      d.previous = row.content;
      if (row.content === addr && d.mode === "change") return "العنوان مطابق";
      result = await api(path + "/" + row.id, "PATCH", { content: addr });
    }
    check(
      result.name === d.name && result.type === "A" && result.content === addr,
      "تعذّر تأكيد التحديث",
    );
    if (typeof result.proxied === "boolean") proxySeen(d, result);
    if (!rows.length || rows[0].content !== addr) invalidateWeb(d.id);
    return rows.length ? "تم تحديث السجل" : "تم إنشاء سجل A";
  }

  // Resolve each address source once per sweep. Revisions protect concurrent edits.
  async function tick() {
    if (working || !get("SELECT id FROM admin")) return;
    const due = all(
      "SELECT d.*,k.secret,k.label FROM domains d JOIN keys k ON k.id=d.k WHERE enabled=1 AND due<=? ORDER BY due,d.id",
      now(),
    );
    if (!due.length && ipAt && now() - ipAt < 300) return;
    working = true;
    try {
      const cache = new Map();
      function resolveOnce(src) {
        if (!cache.has(src)) cache.set(src, address(src));
        return cache.get(src);
      }
      async function updatePublic() {
        try {
          ip = await resolveOnce("public");
          ipError = "";
        } catch {
          ip = "";
          ipError = "تعذّر جلب العنوان العام";
        }
        ipAt = now();
      }
      const banner =
        !ipAt || now() - ipAt >= 300 || due.some((d) => d.source === "public")
          ? updatePublic()
          : null;
      let cursor = 0;
      async function worker() {
        while (cursor < due.length) {
          const d = due[cursor++];
          if (!current(d) || repairs.has(d.id)) continue;
          busy.add(d.id);
          try {
            let msg,
              status = "ok",
              addr;
            try {
              addr = await resolveOnce(d.source);
              if (!current(d)) continue;
              msg = await sync(d, addr);
            } catch (e) {
              status = "err";
              msg =
                e instanceof Notice
                  ? e.message
                  : "تعذّر الاتصال. ستتم إعادة المحاولة في الموعد التالي";
            }
            if (!current(d) || repairs.has(d.id)) continue;
            const at = now();
            db.exec("BEGIN");
            try {
              if (status === "ok") notifyIP(d, addr);
              run(
                "UPDATE domains SET last=?, due=?, status=?, msg=?, ip=? WHERE id=?",
                at,
                at + d.minutes * 60,
                status,
                msg,
                status === "ok" ? addr : d.ip,
                d.id,
              );
              run("INSERT INTO logs(at,name,status,msg) VALUES(?,?,?,?)", at, d.name, status, msg);
              run("DELETE FROM logs WHERE id <= (SELECT max(id)-300 FROM logs)");
              db.exec("COMMIT");
            } catch (e) {
              db.exec("ROLLBACK");
              throw e;
            }
          } finally {
            busy.delete(d.id);
          }
        }
      }
      await Promise.all([banner, ...Array.from({ length: Math.min(3, due.length) }, worker)]);
    } finally {
      working = false;
    }
  }
  function schedule() {
    tick().catch(() => console.error("Scheduler error"));
  }
  setInterval(schedule, 3000);

  const sessions = new Map(),
    failures = new Map();
  function hash(p, salt) {
    return c.scryptSync(p, salt, 64, { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
  }
  function addBatch(b, info) {
    const minutes = Number(b.minutes);
    check(
      !b.id &&
        Array.isArray(b.names) &&
        b.names.length &&
        Number.isInteger(minutes) &&
        minutes >= 1 &&
        minutes <= 525600 &&
        ["change", "always"].includes(b.mode),
      "intervalError",
    );
    const allowed = new Set(info.zones.filter((z) => z.active).map((z) => z.name));
    const names = [...new Set(b.names.map(domain))];
    names.forEach(canPublish);
    const chosen = selectedSource(b);
    check(!names.some((n) => chosen === "dns:" + n), "selfSource");
    check(
      names.every((n) => allowed.has(n)),
      "zoneMissing",
    );
    db.exec("BEGIN");
    let added = 0;
    try {
      const k = keyId(b);
      for (const name of names) {
        added += run(
          "INSERT INTO domains(name,k,minutes,mode,source) VALUES(?,?,?,?,?) ON CONFLICT(name) DO NOTHING",
          name,
          k,
          minutes,
          b.mode,
          chosen,
        ).changes;
      }
      db.exec("COMMIT");
    } catch (e) {
      db.exec("ROLLBACK");
      throw e;
    }
    setImmediate(schedule);
    return { added, skipped: names.length - added };
  }
  const repairs = new Set();
  db.exec("CREATE TABLE IF NOT EXISTS redirects (name TEXT PRIMARY KEY, state TEXT NOT NULL)");
  db.exec(
    "CREATE TABLE IF NOT EXISTS https_issues (domain_id INTEGER PRIMARY KEY REFERENCES domains(id) ON DELETE CASCADE, issue TEXT NOT NULL)",
  );
  async function bindAccess(b, sid) {
    const id = Number(b.id),
      d = get("SELECT * FROM domains WHERE id=?", id);
    check(d && d.rev === b.rev, "recheck");
    const data = { action: "key", key: "new", apiKey: b.apiKey, alias: "Madar · " + d.name };
    await discover(data, false);
    const { key, email } = data.verified;
    const { path } = await resolveRecord((p) => cloud(email, key, p), d.name, true);
    if (
      b.https ||
      httpsState(d.name) !== "off" ||
      get("SELECT issue FROM https_issues WHERE domain_id=?", id)?.issue === "ruleDenied"
    ) {
      await cloud(
        email,
        key,
        path.split("/dns_records")[0] + "/rulesets/phases/http_request_dynamic_redirect/entrypoint",
      );
    }
    check(
      sessions.get(sid) > now() && get("SELECT id FROM domains WHERE id=? AND rev=?", id, d.rev),
      "recheck",
    );
    check(!busy.has(id) && !repairs.has(id), "retrySoon");
    db.exec("BEGIN");
    try {
      const k = keyId(data);
      run("UPDATE domains SET k=?,rev=rev+1 WHERE id=?", k, id);
      db.exec("COMMIT");
    } catch (e) {
      db.exec("ROLLBACK");
      throw e;
    }
    return { ok: true };
  }

  db.exec(
    "CREATE TABLE IF NOT EXISTS certificates(domain_id INTEGER PRIMARY KEY REFERENCES domains(id) ON DELETE CASCADE,rev INTEGER,checked INTEGER,expires INTEGER,issue TEXT,level TEXT,issuer TEXT)",
  );
  const certJobs = new Map();

  // The public TLS endpoint can be a Cloudflare edge rather than the origin.
  function certificateState(cert) {
    if (!cert) return null;
    const left = cert.expires ? cert.expires - now() : null;
    const issue = left !== null && left <= 0 ? "sslExpired" : cert.issue;
    const level =
      issue === "sslPrivate"
        ? "skip"
        : issue
          ? "err"
          : left <= 7 * 86400
            ? "urgent"
            : left <= 30 * 86400
              ? "warn"
              : "ok";
    return {
      issue,
      level,
      checked: cert.checked,
      expires: cert.expires,
      issuer: cert.issuer,
      days: left === null ? null : Math.max(0, Math.floor(left / 86400)),
    };
  }
  async function inspectCertificate(name) {
    const tls = require("node:tls");
    const resolver = new (require("node:dns").promises.Resolver)({ timeout: 2500, tries: 2 });
    const addresses = await resolver.resolve4(name + ".").catch(() => []);
    if (!addresses.length) return { issue: "sslDns" };
    if (!addresses.every(publicV4)) return { issue: "sslPrivate" };
    return new Promise((resolve) => {
      // Diagnostic handshake only. Never send application data. Inspect the peer even if validation fails.
      const socket = tls.connect({
        host: addresses[0],
        port: 443,
        servername: name,
        minVersion: "TLSv1.2",
        rejectUnauthorized: false,
      });
      let done = false;
      const timer = setTimeout(() => finish({ issue: "sslTimeout" }), 8500);
      function finish(value) {
        if (done) return;
        done = true;
        clearTimeout(timer);
        socket.destroy();
        resolve(value);
      }
      socket.once("error", (e) =>
        finish({ issue: e.code === "ETIMEDOUT" ? "sslTimeout" : "sslUnreachable" }),
      );
      socket.once("close", () => finish({ issue: "sslUnreachable" }));
      socket.once("secureConnect", () => {
        try {
          const cert = socket.getPeerCertificate();
          const expires = Math.floor(Date.parse(cert.valid_to) / 1000);
          const start = Date.parse(cert.valid_from);
          if (!Number.isFinite(expires) || !Number.isFinite(start))
            return finish({ issue: "sslUnknown" });
          const error = String(socket.authorizationError || "");
          let issue = "";
          if (expires <= now()) issue = "sslExpired";
          else if (start > Date.now()) issue = "sslFuture";
          else if (tls.checkServerIdentity(name, cert)) issue = "sslMismatch";
          else if (!socket.authorized)
            issue =
              error === "CERT_HAS_EXPIRED"
                ? "sslChainExpired"
                : error.includes("SELF_SIGNED")
                  ? "sslSelf"
                  : "sslTrust";
          finish({
            expires,
            issue,
            issuer: String(cert.issuer?.O || cert.issuer?.CN || "").slice(0, 100),
          });
        } catch {
          finish({ issue: "sslUnknown" });
        }
      });
    });
  }
  function invalidateCert(id) {
    if (id) {
      run("UPDATE certificates SET checked=0 WHERE domain_id=?", id);
      certJobs.delete(id);
    } else {
      run("UPDATE certificates SET checked=0");
      certJobs.clear();
    }
  }
  function sslSweep() {
    if (certJobs.size >= 4) return;
    const list = all(
      "SELECT d.id,d.name,d.rev,c.level,c.checked,c.rev AS lastRev FROM domains d LEFT JOIN certificates c ON c.domain_id=d.id WHERE d.enabled=1 AND (c.checked IS NULL OR c.rev<>d.rev OR c.checked+CASE WHEN c.level='err' THEN 900 ELSE 3600 END<=?) ORDER BY coalesce(c.checked,0),d.id",
      now(),
    );
    for (const d of list) {
      if (certJobs.size >= 4) break;
      if (busy.has(d.id) || repairs.has(d.id) || certJobs.has(d.id)) continue;
      const job = Symbol();
      certJobs.set(d.id, job);
      inspectCertificate(d.name)
        .catch(() => ({ issue: "sslUnknown" }))
        .then((v) => {
          if (certJobs.get(d.id) !== job || !current(d)) return;
          const checked = now(),
            status = certificateState({ ...v, checked });
          run(
            "INSERT OR REPLACE INTO certificates(domain_id,rev,checked,expires,issue,level,issuer) VALUES(?,?,?,?,?,?,?)",
            d.id,
            d.rev,
            checked,
            v.expires || null,
            v.issue || "",
            status.level,
            v.issuer || "",
          );
          if (
            d.level !== status.level &&
            status.level !== "skip" &&
            (d.level || status.level !== "ok")
          ) {
            run(
              "INSERT INTO logs(at,name,status,msg) VALUES(?,?,?,?)",
              checked,
              d.name,
              status.level === "ok" ? "ok" : "err",
              status.issue ||
                { ok: "sslRestored", urgent: "sslUrgent", warn: "sslSoon" }[status.level],
            );
            run("DELETE FROM logs WHERE id <= (SELECT max(id)-300 FROM logs)");
          }
        })
        .catch(() => console.error("Certificate check failed"))
        .finally(() => {
          if (certJobs.get(d.id) === job) certJobs.delete(d.id);
        });
    }
  }
  setInterval(sslSweep, 4000);
  // Both addresses are operator settings. Never accept a manager URL from the browser.
  function originSetting(key) {
    const raw = process.env[key]?.trim();
    if (!raw) return "";
    const url = new URL(raw);
    if (
      !["http:", "https:"].includes(url.protocol) ||
      url.username ||
      url.password ||
      url.pathname !== "/" ||
      url.search ||
      url.hash
    )
      throw Error("Expected an HTTP(S) origin in " + key);
    return url.origin;
  }
  const manager = originSetting("NPM_URL"),
    madarOrigin = originSetting("MADAR_ORIGIN");
  const npmSessions = new Map(),
    npmBase = manager + "/api/";
  let npmWriting = false;
  setInterval(() => {
    for (const [sid, s] of npmSessions)
      if (s.until <= now() || !sessions.has(sid)) npmSessions.delete(sid);
  }, 30000);
  async function npmCall(token, path, method = "GET", data) {
    let r, v;
    try {
      r = await fetch(npmBase + path, {
        method,
        redirect: "error",
        signal: AbortSignal.timeout(method === "GET" ? 12000 : 190000),
        headers: {
          "Content-Type": "application/json",
          ...(token ? { Authorization: "Bearer " + token } : {}),
        },
        body: data === undefined ? undefined : JSON.stringify(data),
      });
      v = await r.json();
    } catch {
      throw new Notice("npNet");
    }
    check(
      r.ok,
      r.status === 401
        ? "npLogin"
        : r.status === 403
          ? "npPermission"
          : method === "GET"
            ? "npNet"
            : "npFail",
    );
    return v;
  }
  function matchesHost(name, pattern) {
    return name === pattern || pattern === "*." + name.split(".").slice(1).join(".");
  }
  async function npmInfo(token, name) {
    const [hosts, certs] = await Promise.all(
      ["proxy-hosts", "certificates"].map((p) => npmCall(token, "nginx/" + p)),
    );
    check(Array.isArray(hosts) && Array.isArray(certs), "npPermission");
    const rows = hosts.filter((x) => x.enabled && x.domain_names.includes(name));
    check(rows.length === 1, "npMissing");
    const h = rows[0],
      current = Number(h.certificate_id) || 0;
    const covers = (x) =>
      h.domain_names.every((n) => x.domain_names.some((p) => matchesHost(n, p)));
    const idOK = (x) => Number.isSafeInteger(x) && x > 0;
    check(idOK(h.id), "npMissing");
    const options = certs
      .filter((x) => idOK(x.id) && x.provider === "letsencrypt" && covers(x))
      .map((x) => ({
        id: x.id,
        names: x.domain_names,
        expiry: x.expires_on,
        dns: !!x.meta?.dns_challenge,
      }));
    const attached = options.find((x) => x.id === current);
    const action = current
      ? attached
        ? "renew"
        : "manual"
      : h.domain_names.length !== 1
        ? "manual"
        : options.some((x) => Date.parse(x.expiry.replace(" ", "T") + "Z") > Date.now())
          ? "attach"
          : "issue";
    const summary = { host: h.id, names: h.domain_names, current, options, action };
    return {
      ...summary,
      stamp: c.createHash("sha256").update(JSON.stringify(summary)).digest("hex"),
    };
  }
  async function manageCert(b, sid) {
    const d = get("SELECT id,name FROM domains WHERE id=?", Number(b.id));
    check(d && d.name === b.name, "invalid");
    let s = npmSessions.get(sid);
    if (b.action === "npExit") {
      npmSessions.delete(sid);
      return { ok: true };
    }
    if (b.action === "npLogin") {
      check(clean(b.email) && typeof b.password === "string" && b.password.length > 0, "npLogin");
      let v = await npmCall(null, "tokens", "POST", {
        identity: clean(b.email),
        secret: b.password,
      });
      if (v.requires_2fa) {
        check(clean(b.otp), "npOTP");
        v = await npmCall(null, "tokens/2fa", "POST", {
          challenge_token: v.challenge_token,
          code: clean(b.otp),
        });
      }
      check(v.token && sessions.get(sid) > now(), "npLogin");
      s = { token: v.token, until: now() + 600 };
      npmSessions.set(sid, s);
    }
    if (!s || s.until <= now()) return { login: true, manager };
    const inspect = () => npmInfo(s.token, d.name);
    if (b.action !== "npApply") return inspect();
    check(b.confirmed === true && !npmWriting, "npWait");
    npmWriting = true;
    try {
      const before = await inspect();
      const valid = () =>
        check(
          npmSessions.get(sid) === s &&
            s.until > now() &&
            sessions.get(sid) > now() &&
            get("SELECT name FROM domains WHERE id=?", d.id)?.name === d.name,
          "npStale",
        );
      valid();
      check(
        before.stamp === b.stamp && before.action === b.operation && before.action !== "manual",
        "npStale",
      );
      let id = before.current;
      if (before.action === "renew") {
        await npmCall(s.token, "nginx/certificates/" + id + "/renew", "POST", {});
      } else {
        if (before.action === "issue") {
          check(b.terms === true, "npTerms");
          const issued = await npmCall(s.token, "nginx/certificates", "POST", {
            provider: "letsencrypt",
            domain_names: [d.name],
            meta: { dns_challenge: false },
          });
          id = issued.id;
        } else id = Number(b.cert);
        const fresh = await inspect();
        valid();
        check(
          fresh.host === before.host &&
            !fresh.current &&
            fresh.names.length === 1 &&
            fresh.options.some(
              (x) => x.id === id && Date.parse(x.expiry.replace(" ", "T") + "Z") > Date.now(),
            ),
          "npStale",
        );
        await npmCall(s.token, "nginx/proxy-hosts/" + fresh.host, "PUT", { certificate_id: id });
      }
      const after = await inspect(),
        updated = after.options.find((x) => x.id === id);
      check(after.current === id && updated && after.host === before.host, "npStale");
      if (before.action === "renew")
        check(updated.expiry !== before.options.find((x) => x.id === id).expiry, "npVerify");
      invalidateWeb(d.id);
      setTimeout(() => invalidateCert(d.id), 30000);
      return { ...after, done: true };
    } finally {
      npmWriting = false;
    }
  }

  function sslView(d) {
    if (!d.enabled) return null;
    const row = get(
      "SELECT * FROM certificates WHERE domain_id=? AND rev=? AND checked>0",
      d.id,
      d.rev,
    );
    return certificateState(row);
  }

  db.exec(
    `
    
    CREATE TABLE IF NOT EXISTS telegram(
      id INTEGER PRIMARY KEY CHECK(id=1),
      secret TEXT,
      chat TEXT,
      lang TEXT,
      err TEXT DEFAULT '',
      due INTEGER DEFAULT 0,
      sent INTEGER DEFAULT 0
    );
    
    CREATE TABLE IF NOT EXISTS incidents(
      domain_id INTEGER REFERENCES domains(id) ON DELETE CASCADE,
      kind TEXT,
      code TEXT,
      detail TEXT,
      PRIMARY KEY(domain_id,
      kind)
    );
    
    CREATE TABLE IF NOT EXISTS delivery(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      domain_id INTEGER REFERENCES domains(id) ON DELETE CASCADE,
      body TEXT,
      tries INTEGER DEFAULT 0
    );
    `,
  );
  // Independent delivery preferences. Existing subscriptions keep their original categories.
  const categories = { DDNS: 1, SSL: 2, HTTP: 4, HTTPS: 8, Recovery: 16, IP: 32 };
  db.exec("BEGIN");
  for (const [table, col, def] of [
    ["domains", "tg_enabled", 1],
    ["domains", "tg_mask", 31],
    ["delivery", "required", 0],
  ]) {
    if (!all("PRAGMA table_info(" + table + ")").some((x) => x.name === col))
      db.exec("ALTER TABLE " + table + " ADD COLUMN " + col + " INTEGER NOT NULL DEFAULT " + def);
  }
  for (const m of all("SELECT id,body FROM delivery WHERE required=0")) {
    const kind = m.body.split("\n")[1]?.split(" · ")[1];
    run(
      "UPDATE delivery SET required=? WHERE id=?",
      (categories[kind] || 15) | (m.body.startsWith("✅") ? 16 : 0),
      m.id,
    );
  }
  db.exec("COMMIT");
  function savePrefs(b) {
    const { enabled, mask } = b;
    const bulk = b.targets !== undefined;
    const targets = bulk ? b.targets : [b];
    check(
      Array.isArray(targets) &&
        targets.length &&
        typeof enabled === "boolean" &&
        Number.isInteger(mask) &&
        mask >= 0 &&
        mask <= 63,
      "invalid",
    );
    check(!enabled || mask & 47, "tgPick");
    const active = enabled ? mask : 0;
    const seen = new Set();
    db.exec("BEGIN");
    try {
      const find = db.prepare("SELECT name,tg_mask,tg_enabled FROM domains WHERE id=?");
      const update = db.prepare("UPDATE domains SET tg_enabled=?,tg_mask=? WHERE id=?");
      const purge = db.prepare(
        "DELETE FROM delivery WHERE domain_id=? AND (required & ?)<>required",
      );
      const reset = db.prepare("DELETE FROM incidents WHERE domain_id=? AND kind=?");
      for (const target of targets) {
        const id = target?.id;
        check(Number.isSafeInteger(id) && !seen.has(id), "invalid");
        seen.add(id);
        const d = find.get(id);
        check(
          d &&
            d.name === target.name &&
            (!bulk || (d.tg_mask === target.mask && d.tg_enabled === target.enabled)),
          "tgStale",
        );
        update.run(+enabled, bulk && !enabled ? d.tg_mask : mask, id);
        purge.run(id, active);
        for (const [kind, bit] of Object.entries(categories))
          if (!(active & bit)) reset.run(id, kind);
      }
      db.exec("COMMIT");
    } catch (e) {
      db.exec("ROLLBACK");
      throw e;
    }
    return { ok: true, count: targets.length };
  }

  function notifyIP(d, addr) {
    const old = d.previous && d.previous !== addr ? d.previous : d.ip;
    if (!net.isIPv4(old) || old === addr || !net.isIPv4(addr)) return;
    const cfg = tgRow();
    if (
      !cfg ||
      !get("SELECT id FROM domains WHERE id=? AND tg_enabled=1 AND (tg_mask & 32)!=0", d.id)
    )
      return;
    const tr = (k) => tgText(k, cfg.lang);
    const body =
      "🔄 " +
      tr("tgIP") +
      " · Madar DDNS\n" +
      d.name +
      "\n" +
      tr("tgOld") +
      "  " +
      old +
      "\n" +
      tr("tgNew") +
      "  " +
      addr +
      "\n" +
      new Date().toISOString().slice(0, 16).replace("T", " ") +
      " UTC";
    run("INSERT INTO delivery(domain_id,body,required) VALUES(?,?,32)", d.id, body);
  }

  const tgRow = () => get("SELECT * FROM telegram");
  function tgView() {
    const r = tgRow();
    return r
      ? {
          chat: r.chat,
          lang: r.lang,
          err: r.err,
          sent: r.sent,
          count: get("SELECT count(*) n FROM delivery").n,
        }
      : null;
  }
  async function bot(token, method, data) {
    try {
      const res = await fetch("https://api.telegram.org/bot" + token + "/" + method, {
        method: "POST",
        redirect: "error",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(data),
        signal: AbortSignal.timeout(10000),
      });
      const v = await res.json();
      if (res.ok && v.ok) return v.result;
      const err = new Notice(
        {
          400: "tgChat",
          401: "tgToken",
          403: "tgBlocked",
          404: "tgToken",
          409: "tgWebhook",
          429: "tgLimit",
        }[res.status] || "tgNet",
      );
      err.delay = Number(v.parameters?.retry_after) || 0;
      throw err;
    } catch (e) {
      throw e instanceof Notice ? e : new Notice("tgNet");
    }
  }
  const sendTG = (token, chat, text) =>
    bot(token, "sendMessage", { chat_id: chat, text, link_preview_options: { is_disabled: true } });
  let tgBusy = false;
  async function configureTG(b, sid) {
    const old = tgRow();
    if (b.action === "tgOff") {
      db.exec("BEGIN; DELETE FROM telegram; DELETE FROM incidents; DELETE FROM delivery; COMMIT;");
      return { ok: true };
    }
    const token = clean(b.token) || (old ? open(old.secret) : "");
    check(/^\d{4,20}:[\w-]{25,150}$/.test(token), "tgToken");
    let chat = clean(b.chat);
    const lang = ["en", "ar", "fr"].includes(b.lang) ? b.lang : "en";
    if (!chat) {
      check(/^[a-f0-9]{16}$/.test(b.pair), "tgChat");
      const updates = await bot(token, "getUpdates", { timeout: 0, limit: 100 });
      const match = updates.find(
        (u) =>
          u.message?.chat?.type === "private" &&
          u.message.text === "/start " + b.pair &&
          Math.abs(now() - u.message.date) < 900,
      );
      check(match, "tgPair");
      chat = String(match.message.chat.id);
    }
    check(/^-?[1-9]\d{0,18}$/.test(chat), "tgChat");
    await sendTG(token, chat, "✅ Madar DDNS · " + tgText("tgTest", lang));
    check(sessions.get(sid) > now() && tgRow()?.secret === old?.secret, "login");
    const reset = !old || old.chat !== chat;
    db.exec("BEGIN");
    try {
      if (reset) db.exec("DELETE FROM incidents; DELETE FROM delivery");
      run(
        "INSERT OR REPLACE INTO telegram(id,secret,chat,lang,sent) VALUES(1,?,?,?,?)",
        seal(token),
        chat,
        lang,
        now(),
      );
      db.exec("COMMIT");
    } catch (e) {
      db.exec("ROLLBACK");
      throw e;
    }
    if (reset) redirectsSeen.clear();
    tgScan();
    return { ok: true };
  }
  function incident(d, kind, code, detail, lang) {
    const prev = get("SELECT * FROM incidents WHERE domain_id=? AND kind=?", d.id, kind);
    if ((prev?.code || "") === code) return;
    const tr = (k) => tgText(k, lang);
    const message =
      (code ? (code === "warn" ? "⚠️ " : "🔴 ") + tr("tgAlert") : "✅ " + tr("tgBack")) +
      " · Madar DDNS\n" +
      d.name +
      " · " +
      kind +
      "\n" +
      (code ? detail : tr("tgWas") + " " + prev.detail) +
      "\n" +
      new Date().toISOString().slice(0, 16).replace("T", " ") +
      " UTC";
    const required = categories[kind] | (code ? 0 : categories.Recovery);
    if ((d.tg_mask & required) === required)
      run("INSERT INTO delivery(domain_id,body,required) VALUES(?,?,?)", d.id, message, required);
    if (code) run("INSERT OR REPLACE INTO incidents VALUES(?,?,?,?)", d.id, kind, code, detail);
    else run("DELETE FROM incidents WHERE domain_id=? AND kind=?", d.id, kind);
  }

  // Store alert transitions and their queued messages in the same transaction.
  function tgScan() {
    const cfg = tgRow();
    if (!cfg) return;
    const tr = (k) => tgText(k, cfg.lang);
    db.exec("BEGIN");
    try {
      for (const d of all(
        "SELECT d.*,r.state AS redirect FROM domains d LEFT JOIN redirects r ON r.name=d.name WHERE d.enabled=1 AND d.tg_enabled=1",
      )) {
        const mark = (kind, code, detail) =>
          d.tg_mask & categories[kind] && incident(d, kind, code, detail, cfg.lang);
        if (["ok", "err"].includes(d.status))
          mark("DDNS", d.status === "err" ? "err" : "", tr(d.msg));
        const s = sslView(d);
        if (s && s.level !== "skip") {
          const desc =
            (s.issue ? tr(s.issue) : tr("tgSoon")) +
            (s.days != null
              ? " · " +
                s.days +
                " " +
                tr("tgDays") +
                " · " +
                new Date(s.expires * 1000).toISOString().slice(0, 10)
              : "");
          mark("SSL", s.level === "ok" ? "" : s.issue || s.level, desc);
        }
        const w = redirectsSeen.get(d.id);
        if (!w || w.rev !== d.rev || w.pending || w.kind === "webPrivate") continue;
        const status = w.codes?.at(-1);
        const failure =
          ["webDns", "webFail", "webInvalid", "webLoop"].includes(w.kind) || status >= 500;
        const missing = d.redirect === "on" && !["webYes", "webSecureOther"].includes(w.kind);
        mark(
          "HTTP",
          failure ? w.kind : missing ? "redirect" : "",
          missing && !failure ? tr("tgRedirect") : tr(w.kind) + (status ? " · " + status : ""),
        );
        if (w.site) {
          const bad = w.site >= 500 || w.site < 0;
          mark("HTTPS", bad ? "err" : "", w.site < 0 ? tr("tgDown") : "HTTP " + w.site);
        }
      }
      db.exec("COMMIT");
    } catch (e) {
      db.exec("ROLLBACK");
      throw e;
    }
  }
  async function tgSend() {
    if (tgBusy) return;
    const cfg = tgRow();
    if (!cfg || cfg.due > now()) return;
    const m = get(
      "SELECT q.* FROM delivery q JOIN domains d ON q.domain_id=d.id WHERE d.enabled=1 AND d.tg_enabled=1 AND (d.tg_mask & q.required)=q.required ORDER BY q.id LIMIT 1",
    );
    if (!m) return;
    tgBusy = true;
    try {
      await sendTG(open(cfg.secret), cfg.chat, m.body);
      run("DELETE FROM delivery WHERE id=?", m.id);
      run("UPDATE telegram SET err='',sent=?,due=? WHERE chat=?", now(), now() + 2, cfg.chat);
    } catch (e) {
      run("UPDATE delivery SET tries=tries+1 WHERE id=?", m.id);
      run(
        "UPDATE telegram SET err=?,due=? WHERE secret=?",
        e instanceof Notice ? e.message : "tgNet",
        now() + Math.max(e.delay || 0, Math.min(900, 15 * 2 ** Math.min(m.tries, 6))),
        cfg.secret,
      );
    } finally {
      tgBusy = false;
    }
  }
  async function siteCheck(name, addr) {
    return new Promise((resolve) => {
      const req = require("node:https").get(
        {
          host: addr,
          servername: name,
          port: 443,
          agent: false,
          headers: { Host: name, "User-Agent": "Madar-DDNS/1.0", Connection: "close" },
          signal: AbortSignal.timeout(8500),
        },
        (res) => {
          resolve(res.statusCode);
          res.destroy();
        },
      );
      req.on("error", () => resolve(-1));
    }).catch(() => -1);
  }
  setInterval(() => {
    try {
      tgScan();
    } catch {
      console.error("Alert scan failed");
    }
  }, 5000);
  setInterval(() => tgSend().catch(() => console.error("Alert delivery failed")), 2000);

  const redirectsSeen = new Map(),
    webRunning = new Set();
  function readHttp(url, addr) {
    return new Promise((resolve, reject) => {
      const req = http.get(
        {
          host: addr,
          port: 80,
          path: url.pathname + url.search,
          agent: false,
          headers: {
            Host: url.hostname,
            "User-Agent": "Madar-DDNS/1.0 (HTTP redirect check)",
            Accept: "text/html",
            Connection: "close",
          },
          signal: AbortSignal.timeout(6500),
        },
        (res) => {
          resolve({ status: res.statusCode, location: res.headers.location });
          res.destroy();
        },
      );
      req.on("error", reject);
    });
  }

  // Only follow HTTP hops on the same host. Pin the connection to a checked public IP.
  async function testRedirect(name) {
    const resolver = new (require("node:dns").promises.Resolver)({ timeout: 2200, tries: 2 });
    const ips = await resolver.resolve4(name + ".").catch(() => []);
    if (!ips.length) return { kind: "webDns" };
    if (!ips.every(publicV4)) return { kind: "webPrivate" };
    const site = tgRow() ? await siteCheck(name, ips[0]) : null;
    const visited = new Set(),
      codes = [];
    let url = new URL("http://" + name + "/");
    for (let step = 0; step < 5; step++) {
      if (visited.has(url.href)) return { site, kind: "webLoop", codes };
      visited.add(url.href);
      let reply;
      try {
        reply = await readHttp(url, ips[0]);
      } catch {
        return { site, kind: "webFail", codes };
      }
      const { status, location } = reply;
      codes.push(status);
      if (![301, 302, 303, 307, 308].includes(status))
        return { site, kind: status >= 400 ? "webError" : "webNo", codes };
      if (!location) return { site, kind: "webInvalid", codes };
      let next;
      try {
        next = new URL(location, url);
      } catch {
        return { site, kind: "webInvalid", codes };
      }
      if (next.username || next.password || !["http:", "https:"].includes(next.protocol))
        return { site, kind: "webInvalid", codes };
      const other = next.hostname !== name;
      if (next.protocol === "https:")
        return { site, kind: other ? "webSecureOther" : "webYes", codes, target: next.host };
      if (other || next.port) return { site, kind: "webOther", codes, target: next.host };
      next.hash = "";
      url = next;
    }
    return { site, kind: "webLoop", codes };
  }
  function invalidateWeb(id) {
    invalidateCert(id);
    if (id) redirectsSeen.delete(id);
    else redirectsSeen.clear();
  }
  function webSweep() {
    if (webRunning.size >= 4) return;
    const list = all("SELECT id,name,rev,enabled FROM domains ORDER BY id");
    const ids = new Set(list.map((d) => d.id));
    for (const id of redirectsSeen.keys()) if (!ids.has(id)) redirectsSeen.delete(id);
    for (const d of list) {
      if (webRunning.size >= 4) break;
      if (!d.enabled || busy.has(d.id) || repairs.has(d.id) || webRunning.has(d.id)) continue;
      const prev = redirectsSeen.get(d.id);
      if (
        prev?.rev === d.rev &&
        now() - prev.at <
          (prev.site < 0 || prev.site >= 500 || prev.kind === "webFail" || prev.kind === "webDns"
            ? 60
            : 300)
      )
        continue;
      const pending = { rev: d.rev, pending: true };
      redirectsSeen.set(d.id, pending);
      webRunning.add(d.id);
      testRedirect(d.name)
        .catch(() => ({ kind: "webFail" }))
        .then((value) => {
          if (redirectsSeen.get(d.id) === pending)
            redirectsSeen.set(d.id, { ...value, at: now(), rev: d.rev });
        })
        .finally(() => webRunning.delete(d.id));
    }
  }
  setInterval(webSweep, 4000);

  const proxyCache = new Map();
  function proxySeen(d, row, error) {
    const on = typeof row?.proxied === "boolean" ? row.proxied : null;
    const info = {
      on,
      at: now(),
      rev: d.rev,
      error: error || (!row ? "absent" : on === null ? "proxyUnknown" : ""),
    };
    proxyCache.set(d.id, info);
    if (on === false && httpsState(d.name) === "on") rememberRedirect(d.name, "pending");
    return info;
  }
  async function proxyRead(d) {
    const { key, email } = saved(d);
    const { path, rows, alias } = await resolveRecord((p) => cloud(email, key, p), d.name, true);
    return { path, row: rows[0] || alias };
  }
  let fetchingProxy = false;
  async function refreshProxies() {
    if (fetchingProxy) return;
    fetchingProxy = true;
    try {
      const rows = all(
        "SELECT d.id,d.rev,d.name,k.secret,k.label FROM domains d JOIN keys k ON d.k=k.id",
      );
      const ids = new Set(rows.map((d) => d.id));
      for (const id of proxyCache.keys()) if (!ids.has(id)) proxyCache.delete(id);
      let cursor = 0;
      async function update() {
        while (cursor < rows.length) {
          const d = rows[cursor++],
            old = proxyCache.get(d.id);
          if (busy.has(d.id) || repairs.has(d.id) || (old?.rev === d.rev && now() - old.at < 60))
            continue;
          let row, err;
          try {
            row = (await proxyRead(d)).row;
          } catch (e) {
            err = e instanceof Notice ? e.message : "cfOffline";
          }
          if (
            !busy.has(d.id) &&
            !repairs.has(d.id) &&
            proxyCache.get(d.id) === old &&
            get("SELECT id FROM domains WHERE id=? AND rev=?", d.id, d.rev)
          )
            proxySeen(d, row, err);
          await sleep(250);
        }
      }
      await Promise.all([update(), update()]);
    } finally {
      fetchingProxy = false;
    }
  }
  function proxyView(d) {
    const cached = proxyCache.get(d.id);
    return {
      ...d,
      ssl: sslView(d),
      web: redirectsSeen.get(d.id)?.rev === d.rev ? redirectsSeen.get(d.id) : null,
      proxy: cached?.rev === d.rev && now() - cached.at < 120 ? cached : null,
    };
  }
  async function proxyOption(b, sid) {
    const id = Number(b.id),
      d = get(
        "SELECT d.*,k.secret,k.label FROM domains d JOIN keys k ON k.id=d.k WHERE d.id=?",
        id,
      );
    check(d && d.rev === b.rev, "recheck");
    check(!repairs.has(id) && !busy.has(id), "retrySoon");
    repairs.add(id);
    try {
      const { path, row } = await proxyRead(d);
      const info = proxySeen(d, row);
      check(!info.error, info.error);
      if (b.action === "proxyInfo") return info;
      check(
        typeof b.enable === "boolean" && b.enable !== row.proxied && b.confirm === true,
        "recheck",
      );
      check(row.id && row.name === d.name && row.type === "A", "proxyA");
      if (b.enable) check(publicV4(row.content) && row.proxiable !== false, "httpsUnavailable");
      const { key, email } = saved(d);
      if (!b.enable) {
        const v6 = await cloud(email, key, path + "?type=AAAA&name=" + d.name + "&per_page=100");
        check(Array.isArray(v6) && !v6.some((r) => r.proxied), "proxyV6");
      }
      check(
        sessions.get(sid) > now() && get("SELECT id FROM domains WHERE id=? AND rev=?", id, d.rev),
        "recheck",
      );
      const result = await cloud(
        email,
        key,
        path + "/" + row.id,
        "PATCH",
        b.enable ? { proxied: true, ttl: 1 } : { proxied: false },
      );
      check(
        result?.id === row.id && result.name === d.name && result.proxied === b.enable,
        "proxyUnknown",
      );
      const updated = proxySeen(d, result);
      invalidateWeb(id);
      run(
        "INSERT INTO logs(at,name,status,msg) VALUES(?,?,'ok',?)",
        now(),
        d.name,
        b.enable ? "proxyOn" : "proxyOff",
      );
      return updated;
    } catch (e) {
      if (!["proxyV6", "proxyA", "httpsUnavailable", "recheck"].includes(e.message))
        proxySeen(d, null, e instanceof Notice ? e.message : "proxyUnknown");
      throw e;
    } finally {
      repairs.delete(id);
    }
  }

  async function checkedHTTPS(b, sid) {
    const id = Number(b.id);
    try {
      const result = await httpsOption(b, sid);
      if (b.action === "httpsSet") invalidateWeb(Number(b.id));
      run("DELETE FROM https_issues WHERE domain_id=?", id);
      return result;
    } catch (e) {
      if (
        get("SELECT id FROM domains WHERE id=?", id) &&
        !["retrySoon", "invalid", "login"].includes(e.message)
      ) {
        run(
          "INSERT INTO https_issues(domain_id,issue) VALUES(?,?) ON CONFLICT(domain_id) DO UPDATE SET issue=excluded.issue",
          id,
          e.message === "ruleDenied" ? "ruleDenied" : "unknown",
        );
      }
      throw e;
    }
  }
  function httpsState(name) {
    return get("SELECT state FROM redirects WHERE name=?", name)?.state || "off";
  }
  function rememberRedirect(name, state) {
    if (state === "off") run("DELETE FROM redirects WHERE name=?", name);
    else
      run(
        "INSERT INTO redirects(name,state) VALUES(?,?) ON CONFLICT(name) DO UPDATE SET state=excluded.state",
        name,
        state,
      );
  }

  // Operate on Madar-managed redirects only. Preserve unrelated zone rules.
  async function httpsOption(b, sid) {
    const id = Number(b.id);
    const d = get(
      "SELECT d.*,k.label,k.secret FROM domains d JOIN keys k ON d.k=k.id WHERE d.id=?",
      id,
    );
    check(d, "invalid");
    check(!repairs.has(id) && !busy.has(id), "retrySoon");
    repairs.add(id);
    try {
      const { key, email } = saved(d);
      const api = (path, method = "GET", data) => {
        check(
          sessions.get(sid) > now() &&
            get("SELECT id FROM domains WHERE id=? AND rev=?", id, d.rev),
          "recheck",
        );
        return cloud(email, key, path, method, data);
      };
      const { path, rows } = await resolveRecord(api, d.name, true);
      let row = rows[0];
      const base = path.slice(0, -"/dns_records".length) + "/rulesets",
        phase = "http_request_dynamic_redirect";
      const ref =
        "madar_https_" +
        c
          .createHmac("sha256", master)
          .update("redirect:" + d.name)
          .digest("hex")
          .slice(0, 24);
      const rule = {
        ref,
        description: "Madar HTTPS " + d.name.slice(0, 220),
        enabled: true,
        action: "redirect",
        expression: '(http.host eq "' + d.name + '" and not ssl)',
        action_parameters: {
          from_value: {
            target_url: { expression: 'concat("https://' + d.name + '", http.request.uri.path)' },
            status_code: 307,
            preserve_query_string: true,
          },
        },
      };
      function parseSet(input) {
        const set = Array.isArray(input)
          ? input.find((x) => x.phase === phase && x.kind === "zone")
          : input;
        if (!set) return { set: null, found: null };
        check(
          set.id && (!set.phase || set.phase === phase) && (!set.rules || Array.isArray(set.rules)),
          "badRuleData",
        );
        const found = (set.rules || []).find((x) => x.ref === ref);
        if (found) {
          const value = found.action_parameters?.from_value;
          check(
            found.id &&
              found.action === "redirect" &&
              found.expression === rule.expression &&
              value?.target_url?.expression ===
                rule.action_parameters.from_value.target_url.expression &&
              Number(value.status_code) === 307 &&
              value.preserve_query_string === true,
            "ruleChanged",
          );
        }
        return { set, found };
      }
      async function read() {
        const v = parseSet(await api(base + "/phases/" + phase + "/entrypoint"));
        if (v.set && !v.set.rules) {
          const detail = await api(base + "/" + v.set.id);
          check(detail?.id === v.set.id, "badRuleData");
          return parseSet(detail);
        }
        return v;
      }
      async function confirmRule(expected, response) {
        const matches = (v) => (expected ? !!v.found && v.found.enabled !== false : !v.found);
        const byId = response?.id && Array.isArray(response.rules) ? response.id : set?.id;
        for (const ms of [0, 350, 900, 1800]) {
          if (ms) await sleep(ms);
          const v = await read();
          if (matches(v) && (!expected || v.set)) return v;
        }
        if (expected && byId) {
          const v = parseSet(await api(base + "/" + byId));
          if (matches(v)) return v;
        }
        throw new Notice(expected ? "ruleNotVisible" : "ruleStillThere");
      }

      let { set, found } = await read();
      const state = () =>
        !found ? "off" : found.enabled !== false && row?.proxied ? "on" : "pending";
      const info = () => {
        proxySeen(d, row);
        rememberRedirect(d.name, state());
        return {
          name: d.name,
          mode: state(),
          proxy: !!row?.proxied,
          canEnable: !!row && publicV4(row.content) && row.proxiable !== false,
          record: !!row,
          rule: !!found,
        };
      };
      const before = info();
      if (b.action === "httpsInfo") return before;
      check(
        b.name === d.name &&
          b.mode === before.mode &&
          b.proxy === before.proxy &&
          typeof b.enable === "boolean",
        "recheck",
      );
      if (b.enable) {
        check(before.canEnable, "httpsUnavailable");
        check(row.proxied || b.allowProxy === true, "proxyConfirm");
        if (!found || found.enabled === false) {
          let updated;
          if (!set)
            updated = await api(base, "POST", {
              name: "Madar HTTPS redirects",
              kind: "zone",
              phase,
              rules: [rule],
            });
          else if (!found) updated = await api(base + "/" + set.id + "/rules", "POST", rule);
          else updated = await api(base + "/" + set.id + "/rules/" + found.id, "PATCH", rule);
          ({ set, found } = await confirmRule(true, updated));
          info();
        }
        if (!row.proxied) {
          const latest = (await resolveRecord(api, d.name)).rows[0];
          check(latest && latest.id === row.id && latest.content === row.content, "recheck");
          if (!latest.proxied) {
            try {
              row = await api(path + "/" + row.id, "PATCH", { proxied: true, ttl: 1 });
            } catch {
              throw new Notice("proxyFailed");
            }
          } else row = latest;
          check(row?.proxied && row.name === d.name, "proxyFailed");
        }
      } else if (found) {
        await api(base + "/" + set.id + "/rules/" + found.id, "DELETE");
        ({ set, found } = await confirmRule(false));
      }
      const result = info();
      run(
        "INSERT INTO logs(at,name,status,msg) VALUES(?,?,'ok',?)",
        now(),
        d.name,
        b.enable ? "httpsOn" : "httpsOff",
      );
      return result;
    } finally {
      repairs.delete(id);
    }
  }

  async function repair(b, sid) {
    const id = Number(b.id),
      d = get(
        "SELECT d.*,k.label,k.secret FROM domains d JOIN keys k ON d.k=k.id WHERE d.id=?",
        id,
      );
    check(d && d.enabled, "invalid");
    check(!repairs.has(id) && !busy.has(id), "retrySoon");
    repairs.add(id);
    try {
      const { key, email } = saved(d);
      const { alias, path } = await resolveRecord((path) => cloud(email, key, path), d.name, true);
      check(
        alias && alias.name === d.name && alias.type === "CNAME" && alias.id && alias.content,
        "recheck",
      );
      check(
        !alias.meta?.managed_by_apps &&
          !alias.meta?.managed_by_argo_tunnel &&
          !alias.meta?.managed_by_tags &&
          !alias.meta?.managed_by_dashboard &&
          !/\.(cfargotunnel\.com|pages\.dev|workers\.dev)\.?$/i.test(alias.content),
        "managed",
      );
      const addr = await address(d.source);
      check(publicV4(addr) || !alias.proxied, "privateProxy");
      const proof = c
        .createHmac("sha256", master)
        .update(
          JSON.stringify([
            sid,
            id,
            d.rev,
            path,
            alias.id,
            alias.content,
            alias.modified_on,
            alias.proxied,
            alias.ttl,
            addr,
          ]),
        )
        .digest("hex");
      if (b.action === "review")
        return { name: d.name, target: alias.content, addr, proof, proxied: !!alias.proxied };
      check(
        current(d) && sessions.get(sid) > now() && proof === b.proof && b.confirm === true,
        "recheck",
      );
      const payload = {
        type: "A",
        name: d.name,
        content: addr,
        ttl: alias.ttl || 1,
        proxied: !!alias.proxied,
      };
      if (alias.comment) payload.comment = alias.comment;
      if (Array.isArray(alias.tags)) payload.tags = alias.tags;
      const result = await cloud(email, key, path + "/" + alias.id, "PUT", payload);
      check(result?.type === "A" && result.name === d.name && result.content === addr, "recheck");
      const at = now();
      run(
        "UPDATE domains SET rev=rev+1,status='ok',msg='converted',last=?,ip=?,due=? WHERE id=? AND rev=?",
        at,
        addr,
        at + d.minutes * 60,
        id,
        d.rev,
      );
      run(
        "INSERT INTO logs(at,name,status,msg) VALUES(?,?,'ok',?)",
        at,
        d.name,
        "converted · " + alias.content + " → " + addr,
      );
      return { ok: true };
    } finally {
      repairs.delete(id);
    }
  }

  function actions(b) {
    check(
      !repairs.has(Number(b.id)) || !["toggle", "delete", "save"].includes(b.action),
      "retrySoon",
    );
    const id = Number(b.id || 0);
    check(Number.isSafeInteger(id), "invalid");
    if (b.action === "save") {
      const name = domain(b.name),
        minutes = Number(b.minutes),
        chosen = selectedSource(b);
      canPublish(name);
      check(chosen !== "dns:" + name, "selfSource");
      check(
        Number.isInteger(minutes) &&
          minutes >= 1 &&
          minutes <= 525600 &&
          ["change", "always"].includes(b.mode),
        "intervalError",
      );
      check(!get("SELECT id FROM domains WHERE name=? AND id<>?", name, id), "duplicate");
      check(!id || get("SELECT id FROM domains WHERE id=?", id), "invalid");
      db.exec("BEGIN");
      try {
        const k = keyId(b);
        if (id && get("SELECT name FROM domains WHERE id=?", id)?.name !== name) {
          run("DELETE FROM delivery WHERE domain_id=?", id);
          run("DELETE FROM incidents WHERE domain_id=?", id);
        }
        if (id)
          run(
            "UPDATE domains SET name=?,k=?,minutes=?,mode=?,source=?,rev=rev+1,due=0,last=0,ip='',status='wait',msg='' WHERE id=?",
            name,
            k,
            minutes,
            b.mode,
            chosen,
            id,
          );
        else
          run(
            "INSERT INTO domains(name,k,minutes,mode,source) VALUES(?,?,?,?,?)",
            name,
            k,
            minutes,
            b.mode,
            chosen,
          );
        db.exec("COMMIT");
      } catch (e) {
        db.exec("ROLLBACK");
        throw e;
      }
    } else if (b.action === "key") {
      keyId(b);
    } else if (b.action === "rotate") {
      const row = get("SELECT * FROM keys WHERE id=?", id);
      check(row && row.secret === b.previous, "invalid");
      const label = clean(b.alias) || b.verified.email || "Token · " + b.firstZone;
      check(
        label.length <= 320 && !get("SELECT id FROM keys WHERE label=? AND id<>?", label, id),
        "labelUsed",
      );
      run(
        "UPDATE keys SET label=?,secret=? WHERE id=?",
        label,
        seal(JSON.stringify(b.verified)),
        id,
      );
      run("UPDATE domains SET rev=rev+1,due=0,status='wait',msg='' WHERE k=?", id);
    } else if (b.action === "removeKey") {
      check(!get("SELECT id FROM domains WHERE k=?", id), "inUse");
      run("DELETE FROM keys WHERE id=?", id);
    } else if (b.action === "delete") {
      run("DELETE FROM domains WHERE id=?", id);
    } else if (b.action === "toggle") {
      run("UPDATE domains SET enabled=1-enabled,rev=rev+1,due=0 WHERE id=?", id);
    } else if (b.action === "check") {
      invalidateWeb(id);
      run(
        "UPDATE domains SET due=0,status='wait',msg='' WHERE enabled=1 AND (id=? OR ?=0)",
        id,
        id,
      );
    } else throw new Notice("invalid");
    setImmediate(schedule);
  }

  // Dashboard API. Validate the origin and authenticated session before mutations.
  const server = http.createServer(async (req, res) => {
    res.setTimeout(120000);
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader(
      "Content-Security-Policy",
      "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    );
    function send(x, status = 200, type = "application/json") {
      res.writeHead(status, { "Content-Type": type + "; charset=utf-8" });
      res.end(type === "application/json" ? JSON.stringify(x) : x);
    }
    try {
      if (req.method === "GET") {
        if (req.url === "/") return send(html, 200, "text/html");
        if (req.url === "/license") return send(license, 200, "text/plain");
        if (req.url === "/app.js") return send(js, 200, "text/javascript");
        if (req.url === "/app.css") return send(css, 200, "text/css");
        return send({}, 404);
      }
      if (
        req.method !== "POST" ||
        req.url !== "/api" ||
        req.headers["x-madar"] !== "1" ||
        req.headers["content-type"] !== "application/json" ||
        !["http://" + req.headers.host, "https://" + req.headers.host].includes(req.headers.origin)
      )
        return send({ error: "origin" }, 403);
      let raw = "";
      req.setEncoding("utf8");
      for await (const part of req) {
        raw += part;
        if (raw.length > 4194304) return send({ error: "invalid" }, 413);
      }
      const b = JSON.parse(raw),
        admin = get("SELECT * FROM admin");
      const sid = (req.headers.cookie || "").match(/(?:^|;\s*)madar=([a-f0-9]{64})(?:;|$)/)?.[1];
      const auth = sessions.get(sid) > now(),
        cookie =
          "; Path=/; HttpOnly; SameSite=Strict" +
          (req.headers.origin.startsWith("https:") ? "; Secure" : "");
      if (b.action === "logout") {
        npmSessions.delete(sid);
        sessions.delete(sid);
        res.setHeader("Set-Cookie", "madar=; Max-Age=0" + cookie);
        return send({ view: "login" });
      }
      if (["setup", "login"].includes(b.action)) {
        const remote = req.socket.remoteAddress;
        for (const [k, v] of failures) if (v.until <= now()) failures.delete(k);
        const f = failures.get(remote) || { count: 0, until: now() + 300 };
        check(f.count < 8, "limited");
        check(typeof b.password === "string" && b.password.length <= 256, "invalid");
        if (b.action === "setup") {
          check(!admin, "already");
          check(b.password.length > 0, "short");
          const salt = rand();
          run("INSERT INTO admin VALUES(1,?,?)", salt, hash(b.password, salt).toString("hex"));
        } else if (
          !admin ||
          !c.timingSafeEqual(hash(b.password, admin.salt), Buffer.from(admin.hash, "hex"))
        ) {
          f.count++;
          failures.set(remote, f);
          throw new Notice("wrong");
        }
        failures.delete(remote);
        sessions.delete(sid);
        for (const [k, v] of sessions) if (v <= now()) sessions.delete(k);
        const key = rand();
        sessions.set(key, now() + 43200);
        res.setHeader("Set-Cookie", "madar=" + key + "; Max-Age=43200" + cookie);
        setImmediate(schedule);
        return send({ ok: true });
      }
      if (!auth) return send({ view: admin ? "login" : "setup" }, b.action === "state" ? 200 : 401);
      if (["npInfo", "npLogin", "npApply", "npExit"].includes(b.action)) {
        check(manager && madarOrigin && req.headers.origin === madarOrigin, "npLocal");
        res.setTimeout(260000);
        return send(await manageCert(b, sid));
      }
      if (b.action === "prefs") return send(savePrefs(b));
      if (["tgSave", "tgOff"].includes(b.action)) return send(await configureTG(b, sid));
      if (b.action === "bindAccess") return send(await bindAccess(b, sid));
      if (["httpsInfo", "httpsSet"].includes(b.action)) return send(await checkedHTTPS(b, sid));
      if (["review", "convert"].includes(b.action)) return send(await repair(b, sid));
      if (["sources", "source", "previewSource", "oneSource"].includes(b.action))
        return send(await network(b, sid));
      if (b.action === "diagnose") return send(await diagnose(b.id, b.port));
      if (b.action === "state") refreshProxies().catch(() => {});
      if (["proxyInfo", "proxySet"].includes(b.action)) return send(await proxyOption(b, sid));
      if (b.action === "state")
        return send({
          view: "dash",
          tg: tgView(),
          source,
          interfaces: interfaces(),
          ip,
          ipAt,
          ipError,
          domains: all(
            "SELECT d.*,coalesce(r.state,'off') AS https,h.issue AS httpsIssue FROM domains d LEFT JOIN redirects r ON r.name=d.name LEFT JOIN https_issues h ON h.domain_id=d.id ORDER BY d.id DESC",
          ).map(proxyView),
          keys: all("SELECT * FROM keys ORDER BY id").map((r) => {
            const { email } = saved(r);
            return { id: r.id, label: r.label, kind: email ? "global" : "token", email };
          }),
          logs: all("SELECT * FROM logs ORDER BY id DESC LIMIT 100"),
          busy: [...busy],
        });
      if (
        ["discover", "inspect", "save", "key", "rotate", "batch", "subdomains"].includes(b.action)
      ) {
        if (b.action === "rotate") {
          b.previous = get("SELECT secret FROM keys WHERE id=?", Number(b.id))?.secret;
          check(b.previous, "invalid");
        }
        const info = await discover(b, ["discover", "batch"].includes(b.action));
        if (b.action === "discover") return send(info);
        if (b.action === "subdomains") return send(await subdomains(b));
        if (["save", "batch"].includes(b.action)) {
          const target = selectedSource(b);
          if (
            target.startsWith("dns:") &&
            (!b.id || get("SELECT source FROM domains WHERE id=?", Number(b.id))?.source !== target)
          )
            await address(target);
        }
        if (b.action === "batch") {
          check(sessions.get(sid) > now(), "login");
          if (b.key !== "new")
            check(
              get("SELECT secret FROM keys WHERE id=?", Number(b.key))?.secret === b.snapshot,
              "invalid",
            );
          return send(addBatch(b, info));
        }
        if (["save", "inspect"].includes(b.action)) {
          const preview = await preflight(b);
          if (b.action === "inspect") return send(preview);
        }
        if (b.action === "rotate") {
          for (const d of all("SELECT name FROM domains WHERE k=?", Number(b.id))) {
            await preflight({ ...b, name: d.name });
          }
        }
        if (b.key !== "new" && b.action !== "rotate")
          check(
            get("SELECT secret FROM keys WHERE id=?", Number(b.key))?.secret === b.snapshot,
            "invalid",
          );
        check(sessions.get(sid) > now(), "login");
      }
      actions(b);
      send({ ok: true });
    } catch (e) {
      send({ error: e instanceof Notice ? e.message : "invalid" }, 400);
    }
  });
  server.requestTimeout = 20000;
  server.headersTimeout = 15000;

  // The container serves only these resources. Never expose the data directory.
  const readAsset = (name) => fs.readFileSync(require("node:path").join(__dirname, name), "utf8");
  const dictionary = JSON.parse(readAsset("messages.json"));
  const html = readAsset("index.html");
  const css = readAsset("app.css");
  const js =
    "'use strict';\nconst words=" + JSON.stringify(dictionary) + ";\n" + readAsset("app.js");
  const license = readAsset("../LICENSE");
  function tgText(k, lang) {
    const [key, code] = String(k).split(" · ");
    return (
      (dictionary[key]?.[["en", "ar", "fr"].indexOf(lang)] || key) + (code ? " · " + code : "")
    );
  }
  server.listen(8080, "0.0.0.0", () => {
    console.log("Madar DDNS ready on port 8080");
    schedule();
  });
}
