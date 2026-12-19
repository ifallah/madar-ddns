/*
 * Copyright (C) 2026 Madar DDNS Contributors
 * SPDX-License-Identifier: GPL-3.0-only
 */
"use strict";
const el = (id) => document.getElementById(id),
  main = el("main"),
  dlg = el("dlg"),
  globe = el("globe").innerHTML;
let lang = localStorage.getItem("madarLanguage") || "en",
  state = {},
  tab = "domains",
  timer,
  seq = 0;
const esc = (x) =>
  String(x ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
function t(k) {
  if (k === "رفض Cloudflare الطلب · 6003") k = "cfHeaders";
  if (Object.hasOwn(words, k)) return words[k][["en", "ar", "fr"].indexOf(lang)];
  const [key, code] = String(k).split(" · ");
  return (words[key]?.[["en", "ar", "fr"].indexOf(lang)] || key) + (code ? " · " + code : "");
}
function date(n) {
  return n
    ? new Date(n * 1000).toLocaleString(lang, {
        month: "short",
        day: "numeric",
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
      })
    : "—";
}
function duration(n) {
  const unit = n % 1440 === 0 ? 1440 : n % 60 === 0 ? 60 : 1;
  return [n / unit, unit, unit === 1440 ? "day" : unit === 60 ? "hr" : "min"];
}
function toast(msg) {
  clearTimeout(timer);
  el("toast").textContent = msg;
  el("toast").hidden = false;
  timer = setTimeout(() => (el("toast").hidden = true), 3500);
}
async function api(action, data = {}) {
  let r;
  try {
    r = await fetch("/api", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Madar": "1" },
      body: JSON.stringify({ ...data, action }),
    });
  } catch {
    throw Error(t("network"));
  }
  const v = await r.json();
  if (r.status === 401) {
    dlg.close();
    state = v;
    render();
    throw Error(t("login"));
  }
  if (v.error) throw Object.assign(Error(t(v.error)), { code: v.error });
  return v;
}
const btn = (a, k, id = 0, cls = "") =>
  '<button type="button" class="' +
  cls +
  '" data-a="' +
  a +
  '" data-id="' +
  id +
  '">' +
  (a === "add" || a === "addkey" ? "＋ " : "") +
  t(k) +
  "</button>";
const option = (v, label, sel) =>
  '<option value="' + v + '"' + (sel ? " selected" : "") + ">" + esc(label) + "</option>";
function auth() {
  const first = state.view === "setup";
  main.innerHTML =
    '<section class="auth"><div class="intro">' +
    globe +
    '<div class="eyebrow">CLOUDFLARE DDNS</div><h1>' +
    t("headline") +
    "</h1><p>" +
    t("pitch") +
    '</p></div><form id="auth"><h2>' +
    t(first ? "setup" : "welcome") +
    "</h2>" +
    (first ? "<p>" + t("first") + "</p>" : "") +
    "<label>" +
    t("password") +
    '<input name="password" type="password" required maxlength="256" autocomplete="' +
    (first ? "new-password" : "current-password") +
    '"></label>' +
    (first
      ? "<label>" +
        t("repeat") +
        '<input name="repeat" type="password" required autocomplete="new-password"></label>'
      : "") +
    '<p class="warn" role="alert"></p><button class="primary">' +
    t(first ? "start" : "login") +
    "</button></form></section>";
}
function quickSource(d) {
  const title =
    sourceTitle(d.source) + (d.source.startsWith("ip:") ? " · " + d.source.slice(3) : "");
  return (
    '<label class="quickSource">' +
    t("source") +
    '<select data-source-id="' +
    d.id +
    '" aria-label="' +
    esc(t("source") + " · " + d.name) +
    '" title="' +
    esc(title) +
    '"><option value="" selected disabled>' +
    esc(title) +
    "</option>" +
    option("public", t("autoPublic")) +
    option("ip:", t("fixed")) +
    option("dns:", t("follow")) +
    state.interfaces.map((x) => option(esc(x.name), "Docker · " + x.name)).join("") +
    "</select></label>"
  );
}
document.addEventListener("change", (e) => {
  const id = Number(e.target.dataset.sourceId);
  if (!id) return;
  const selected = e.target.value;
  e.target.selectedIndex = 0;
  const row = state.domains.find((d) => d.id === id);
  if (row) networkPanel(row, selected);
});
function certAlert(d) {
  return d.enabled && ["err", "warn", "urgent"].includes(d.ssl?.level);
}
function certDays(s) {
  if (!s?.expires || s.issue === "sslExpired") return "";
  if (!s.days) return t("sslToday");
  return new Intl.NumberFormat(lang, { style: "unit", unit: "day", unitDisplay: "long" }).format(
    s.days,
  );
}
function certText(s) {
  if (!s) return t("busy");
  if (s.issue) return t(s.issue);
  return t(s.level === "ok" ? "sslValid" : s.level === "urgent" ? "sslUrgent" : "sslSoon");
}
function certBadge(d) {
  if (!d.enabled) return "";
  const s = d.ssl,
    days = certDays(s);
  const end = s?.expires
    ? new Date(s.expires * 1000).toLocaleDateString(lang, {
        year: "numeric",
        month: "short",
        day: "numeric",
      })
    : "";
  const details = s
    ? [
        s.issuer,
        t("checked") + " · " + date(s.checked),
        s.expires ? new Date(s.expires * 1000).toLocaleString(lang) : "",
      ]
        .filter(Boolean)
        .join(" · ")
    : "";
  return (
    '<div class="certLine ' +
    (s?.level || "") +
    '" title="' +
    esc(details) +
    '"><b>SSL · ' +
    esc(certText(s)) +
    "</b>" +
    (days ? "<strong>" + esc(days) + "</strong>" : "") +
    (end ? "<small>" + t("sslEnd") + " " + esc(end) + "</small>" : "") +
    "</div>"
  );
}
function wantsAlerts() {
  return (
    window.isSecureContext &&
    "Notification" in window &&
    Notification.permission === "granted" &&
    localStorage.getItem("madarSSL") === "yes"
  );
}
function sendCertAlerts(ds) {
  if (!wantsAlerts()) return;
  const changes = [];
  for (const d of ds) {
    if (!d.ssl) continue;
    const k = "madarSSL:" + d.name,
      code = [d.ssl.level, d.ssl.issue, d.ssl.expires].join("/");
    if (localStorage.getItem(k) === code) continue;
    if (certAlert(d)) changes.push([k, code, d]);
    else localStorage.removeItem(k);
  }
  if (!changes.length) return;
  try {
    const body = changes
      .slice(0, 4)
      .map(([, , d]) => d.name + " · " + certText(d.ssl) + " " + certDays(d.ssl))
      .join("\n");
    const note = new Notification("Madar · " + t("sslAlerts") + " (" + changes.length + ")", {
      body,
      tag: "madar-certificates",
    });
    note.onclick = () => {
      window.focus();
      note.close();
    };
    for (const [k, code] of changes) localStorage.setItem(k, code);
  } catch {}
}
function certSummary(ds) {
  const bad = ds.filter(certAlert);
  sendCertAlerts(ds);
  return (
    '<section class="certPanel ' +
    (bad.length ? "attention" : "") +
    '"><div class="between"><strong>' +
    t("sslAlerts") +
    " · " +
    bad.length +
    '</strong><button type="button" data-a="sslAlerts">' +
    t(wantsAlerts() ? "sslStop" : "sslNotify") +
    "</button></div>" +
    (bad.length
      ? '<div class="certList">' +
        bad
          .map(
            (d) =>
              '<button type="button" data-a="sslJump" data-id="' +
              d.id +
              '"><bdi>' +
              esc(d.name) +
              "</bdi> · " +
              esc(certText(d.ssl)) +
              " " +
              esc(certDays(d.ssl)) +
              "</button>",
          )
          .join("") +
        "</div>"
      : "") +
    "<small>" +
    t("sslHelp") +
    "</small></section>"
  );
}
async function allowCertAlerts() {
  if (wantsAlerts()) {
    localStorage.removeItem("madarSSL");
    render();
    return;
  }
  if (!window.isSecureContext || !("Notification" in window)) {
    toast(t("sslLocal"));
    return;
  }
  try {
    if ((await Notification.requestPermission()) !== "granted") {
      toast(t("sslDenied"));
      return;
    }
    localStorage.setItem("madarSSL", "yes");
    render();
    toast(t("sslEnabled"));
  } catch {
    toast(t("sslLocal"));
  }
}

function httpBadge(d) {
  if (!d.enabled) return "";
  const v = d.web;
  const message = v?.kind ? t(v.kind) : t("busy");
  const cls = !v?.kind ? "" : v.kind === "webYes" ? "ok" : v.kind === "webNo" ? "err" : "attention";
  const codes = v?.codes?.length ? " · " + v.codes.join(" → ") : "";
  const target = v?.target && v.target !== d.name ? "<bdi>" + esc(v.target) + "</bdi>" : "";
  return (
    '<div class="httpCheck"><span class="badge ' +
    cls +
    '">' +
    esc(message) +
    "</span>" +
    target +
    '<small dir="ltr">HTTP' +
    esc(codes) +
    "</small>" +
    (v?.at ? "<small>" + t("checked") + " · " + date(v.at) + "</small>" : "") +
    "</div>"
  );
}
function setupKey() {
  if (el("setupKey") && el("setupKey").lang === lang) return;
  delete main.dataset.previous;
  main.innerHTML =
    '<section id="setupKey" lang="' +
    lang +
    '"><form id="firstKey"><div class="eyebrow">CLOUDFLARE · DDNS</div><h1>' +
    t("addkey") +
    "</h1><p>" +
    t("connectHint") +
    '</p><label>API Token / Global API Key<input type="password" dir="ltr" name="apiKey" id="firstSecret" autocomplete="new-password" required maxlength="512"></label><label id="mail" hidden>' +
    t("label") +
    '<input type="email" dir="ltr" name="email" id="email" disabled required autocomplete="off"></label><label>' +
    t("alias") +
    '<input name="alias" maxlength="100"></label><p role="alert" class="warn"></p><button class="primary">' +
    t("connectKey") +
    "</button></form><aside><h2>" +
    t("needKey") +
    "</h2><p>" +
    t("firstSteps") +
    '</p><div class="scopeList" dir="ltr">Zone → Zone → Read<br>Zone → DNS → Edit<br>Zone → Dynamic URL Redirects → Edit</div><a class="makeFirst" target="_blank" rel="noopener noreferrer" href="' +
    esc(tokenURL(true)) +
    '">' +
    t("fullKey") +
    " ↗</a><p>" +
    t("finishKey") +
    "</p></aside></section>";
  el("firstSecret").oninput = () => {
    const global = /^cfk_|^[a-f0-9]{37}$/i.test(
      el("firstSecret")
        .value.trim()
        .replace(/^x-auth-key:\s*/i, ""),
    );
    el("mail").hidden = el("email").disabled = !global;
    el("firstKey").querySelector(".warn").textContent = "";
  };
}

function item(d) {
  const [n, u, k] = duration(d.minutes),
    account = state.keys.find((a) => a.id === d.k)?.label;
  const status = !d.enabled ? "paused" : state.busy.includes(d.id) ? "busy" : d.msg || "wait";
  return (
    '<div class="item" id="domain-' +
    d.id +
    '"><div>' +
    siteLink(d) +
    '<small class="ltr">' +
    esc(account) +
    "</small>" +
    quickSource(d) +
    certBadge(d) +
    btn("np", "npManage", d.id, "tgDomain") +
    " " +
    domainTelegram(d) +
    "</div><div>" +
    n +
    " " +
    t(k) +
    "<small>" +
    t(d.mode) +
    "</small>" +
    httpBadge(d) +
    '</div><div><span class="badge ' +
    (d.enabled ? d.status : "") +
    '">' +
    esc(t(status)) +
    "</span><small>" +
    (d.ip ? "<bdi>" + esc(d.ip) + "</bdi> · " : "") +
    t("checked") +
    " " +
    date(d.last) +
    "</small>" +
    (d.enabled ? "<small>" + t("next") + " " + date(d.due) + "</small>" : "") +
    '</div><div class="row actions">' +
    (d.enabled && d.msg === "يوجد سجل CNAME بنفس الاسم. لم يتم تغييره"
      ? btn("review", "fix", d.id, "primary")
      : "") +
    (d.enabled ? btn("check", "check", d.id) : "") +
    btn("toggle", d.enabled ? "pause" : "resume", d.id) +
    (accessErrors.includes(d.msg) ? btn("access", "askAccess", d.id) : "") +
    '<div class="pairSwitch">' +
    proxyToggle(d) +
    httpsToggle(d) +
    "</div>" +
    btn("edit", "edit", d.id) +
    "</div></div>"
  );
}
let selected = 0,
  lastProbe = null,
  testing = false;
function sourceTitle(value) {
  if (value === "public") return t("public");
  if (value.startsWith("ip:")) return t("fixed");
  if (value.startsWith("dns:")) return t("follow") + " · " + value.slice(4);
  return "Docker · " + value;
}
async function networkPanel(row, selected) {
  dlg.innerHTML =
    '<div class="between"><h2>' +
    t("source") +
    "</h2>" +
    btn("close", "cancel") +
    '</div><div id="netBody"><p>' +
    t("busy") +
    "</p></div>";
  const box = el("netBody");
  dlg.showModal();
  try {
    const v = await api("sources");
    if (row) v.source = row.source;
    if (el("netBody") !== box || !dlg.open) return;
    const items = v.items.concat([
      { name: "ip:", label: t("fixed") },
      { name: "dns:", label: t("follow") },
    ]);
    const active = (x) =>
      row ? selected === x.name : x.label ? v.source.startsWith(x.name) : x.name === v.source;
    box.innerHTML =
      (row ? "<strong><bdi>" + esc(row.name) + "</bdi></strong>" : "") +
      "<label>" +
      t("source") +
      '<select id="sourcePick">' +
      items
        .map((x, i) =>
          option(i, x.label || (i ? x.name + " · Docker — " + x.addr : t("autoPublic")), active(x)),
        )
        .join("") +
      '</select></label><label id="srcLabel" hidden><span id="srcCaption"></span><input id="srcValue" dir="ltr" maxlength="253" autocomplete="off" spellcheck="false"></label><p id="netHint"></p><div class="changeBox" role="status"><small>' +
      t("previewIP") +
      '</small><div id="previewIP" dir="ltr"></div><small id="srcNote"></small></div><p class="warn" id="netErr"></p><label class="agree"><input id="netAgree" type="checkbox">' +
      (row
        ? t("oneSource")
        : t("allAffected") + " (" + state.domains.filter((d) => d.enabled).length + ")") +
      '</label><div class="between"><button id="retryNet">' +
      t("check") +
      '</button><button id="applyNet" class="primary">' +
      t("save") +
      "</button></div><p>" +
      t("portInfo") +
      "</p>";
    const pick = el("sourcePick"),
      agree = el("netAgree"),
      submit = el("applyNet"),
      field = el("srcValue"),
      retry = el("retryNet");
    const draft = {
      "ip:": v.source.startsWith("ip:") ? v.source.slice(3) : "",
      "dns:": v.source.startsWith("dns:") ? v.source.slice(4) : "",
    };
    let current = null,
      generation = 0,
      timer;
    const chosen = () => items[Number(pick.value)];
    const live = () => el("netBody") === box && dlg.open;
    function paint() {
      submit.disabled =
        !current ||
        (row ? [row] : state.domains.filter((d) => d.enabled)).every(
          (d) => d.source === current.source,
        ) ||
        !agree.checked;
    }
    async function preview() {
      const x = chosen(),
        n = ++generation;
      clearTimeout(timer);
      current = null;
      agree.checked = false;
      paint();
      el("netErr").textContent = "";
      el("srcNote").textContent = "";
      el("previewIP").textContent = "—";
      if (x.label && !field.value.trim()) return;
      el("previewIP").textContent = t("busy");
      try {
        const info = await api("previewSource", {
          source: x.name + (x.label ? field.value.trim() : ""),
        });
        if (!live() || n !== generation) return;
        current = info;
        el("previewIP").textContent = info.addr;
        el("srcNote").textContent = info.private
          ? t("internalIP")
          : (row ? [row] : state.domains.filter((d) => d.enabled)).every(
                (d) => d.source === info.source,
              )
            ? t("currentSource")
            : "";
        paint();
      } catch (e) {
        if (live() && n === generation) {
          el("netErr").textContent = e.message;
          el("previewIP").textContent = "—";
        }
      }
    }
    pick.onchange = () => {
      const x = chosen();
      el("srcLabel").hidden = !x.label;
      field.value = draft[x.name] || "";
      field.placeholder = x.name === "ip:" ? "1.2.3.4" : "home.example.com";
      el("srcCaption").textContent = x.name === "ip:" ? "IPv4" : t("sourceHost");
      el("netHint").textContent = t(
        x.name === "public"
          ? "external"
          : x.name === "ip:"
            ? "fixedHint"
            : x.name === "dns:"
              ? "followHint"
              : "privateWarn",
      );
      if (x.label) field.focus();
      preview();
    };
    field.oninput = () => {
      draft[chosen().name] = field.value;
      generation++;
      current = null;
      agree.checked = false;
      paint();
      el("previewIP").textContent = "—";
      el("srcNote").textContent = "";
      el("netErr").textContent = "";
      clearTimeout(timer);
      timer = setTimeout(() => {
        if (live()) preview();
      }, 450);
    };
    retry.onclick = preview;
    agree.onchange = paint;
    pick.onchange();
    submit.onclick = async () => {
      if (!current || !agree.checked) return;
      pick.disabled = field.disabled = retry.disabled = agree.disabled = submit.disabled = true;
      try {
        await api(row ? "oneSource" : "source", {
          id: row?.id,
          rev: row?.rev,
          previous: v.source,
          source: current.source,
          addr: current.addr,
          confirm: true,
        });
        lastProbe = null;
        if (live()) dlg.close();
        await refresh();
        toast(t("saved"));
      } catch (e) {
        if (live()) {
          pick.disabled = field.disabled = retry.disabled = agree.disabled = false;
          if (e.code === "recheck") await preview();
          if (live()) {
            el("netErr").textContent = e.message;
            paint();
          }
        }
      }
    };
  } catch (e) {
    box.textContent = e.message;
  }
}

let tlsPort = Number(localStorage.getItem("madarTlsPort")) || 443;
function pagePing(ds) {
  if (!ds.length) return '<div class="empty">' + btn("add", "add", 0, "primary") + "</div>";
  if (!ds.some((d) => d.id === selected)) {
    selected = ds[0].id;
    lastProbe = null;
  }
  const v = lastProbe;
  const line = (key, detail, status, ok) =>
    '<div class="between line"><div><b>' +
    t(key) +
    "</b><small><bdi>" +
    esc(detail || "—") +
    '</bdi></small></div><span class="badge ' +
    (ok ? "ok" : status === "proxy" || status === "unsupported" ? "" : "err") +
    '">' +
    esc(t(status)) +
    "</span></div>";
  let h =
    '<div class="probeCard"><div class="row"><select id="destination" aria-label="' +
    t("name") +
    '" ' +
    (testing ? "disabled" : "") +
    ">" +
    ds.map((d) => option(d.id, d.name, selected === d.id)).join("") +
    '</select><label class="tlsInput">' +
    t("tlsPort") +
    '<input type="number" id="tlsPort" min="1" max="65535" step="1" value="' +
    tlsPort +
    '" ' +
    (testing ? "disabled" : "") +
    '></label><button type="button" class="primary" data-a="diagnose" ' +
    (testing ? "disabled" : "") +
    ">" +
    t(testing ? "busy" : "test") +
    '</button></div><div id="probeOutput"><p>' +
    t("scope") +
    "</p>";
  if (v && v.name === ds.find((d) => d.id === selected)?.name) {
    h +=
      "<small>" +
      t("checked") +
      " · " +
      date(v.at) +
      '</small><h2 dir="ltr">' +
      esc(v.addr || "—") +
      "</h2>";
    h +=
      line("origin", v.origin, v.cf, v.cf === "matches") +
      line("resolution", v.answers.join(", "), v.dns, v.dns === "matches");
    if (v.ping) {
      h += line(
        "icmp",
        v.ping.count ? v.ping.ms + " ms · " + v.ping.count + "/2" : v.addr,
        v.ping.state,
        v.ping.state === "reply",
      );
      h += line(
        "tls",
        v.name + ":" + v.port + (v.tls.state === "tlsOk" ? " · " + v.tls.ms + " ms" : ""),
        v.tls.state,
        v.tls.state === "tlsOk",
      );
    } else h += "<p>" + t(v.remote ? "remoteOnly" : "skipped") + "</p>";
    if (v.proxied) h += "<p>" + t("proxyInfo") + "</p>";
    if (v.ping && v.ping.state !== "reply") h += "<p>" + t("firewall") + "</p>";
    if (v.dns === "different" && v.cf === "matches") h += "<p>" + t("ttl") + "</p>";
  }
  return h + "</div></div>";
}
document.addEventListener("change", (e) => {
  if (e.target.id === "destination") {
    selected = Number(e.target.value);
    lastProbe = null;
    render();
  }
});

function render() {
  document.documentElement.lang = lang;
  document.documentElement.dir = lang === "ar" ? "rtl" : "ltr";
  el("lang").value = lang;
  el("out").textContent = t("out");
  el("out").hidden = state.view !== "dash";
  if (state.view !== "dash") {
    if (state.view) auth();
    return;
  }
  if (!state.keys.length) {
    setupKey();
    return;
  }
  const ds = state.domains;
  let h =
    '<section class="hero">' +
    globe +
    '<div class="eyebrow">' +
    t("public") +
    '</div><strong dir="ltr">' +
    esc(state.ip || "—") +
    "</strong><small>" +
    (state.ipError ? t(state.ipError) : t("checked") + " · " + date(state.ipAt)) +
    "</small><div>" +
    btn("network", "bulkSource", 0, "netButton") +
    '</div></section><div class="stats">';
  for (const [label, k, n] of [
    ["total", "", ds.length],
    ["healthy", "ok", ds.filter((d) => d.enabled && d.status === "ok").length],
    ["errors", "err", ds.filter((d) => d.enabled && (d.status === "err" || certAlert(d))).length],
  ])
    h += '<div class="stat"><i class="dot ' + k + '"></i>' + t(label) + "<b>" + n + "</b></div>";
  h +=
    "</div>" +
    (ds.length ? certSummary(ds) : "") +
    '<div class="between tgbar">' +
    btn("tg", "tg") +
    (ds.length ? btn("bulkTG", "bulkTG") : "") +
    "<small>" +
    (state.tg
      ? (state.tg.err ? t(state.tg.err) : "✓ " + t("tgOn")) +
        " · " +
        t("tgQueue") +
        " " +
        state.tg.count
      : "") +
    "</small></div><nav>" +
    ["domains", "keys", "ping", "logs"]
      .map((k) => btn(k, k, 0, tab === k ? "active" : ""))
      .join("") +
    "</nav>";
  h +=
    '<div class="between tools"><h2>' +
    t(tab) +
    '</h2><div class="row">' +
    (tab === "domains" && ds.length
      ? btn("check", "all") + btn("add", "add", 0, "primary")
      : tab === "keys" && state.keys.length
        ? btn("addkey", "addkey", 0, "primary")
        : "") +
    '</div></div><div class="card">';
  if (tab === "ping") h += pagePing(ds);
  else if (!state[tab].length) {
    h +=
      '<div class="empty"><div class="symbol">' +
      (tab === "logs" ? "◷" : "＋") +
      "</div><h2>" +
      t(tab === "domains" ? "empty" : tab === "keys" ? "nokeys" : "nologs") +
      "</h2>" +
      (tab === "logs"
        ? ""
        : "<p>" +
          t(tab === "domains" ? "desc" : "hint") +
          "</p>" +
          btn(tab === "keys" ? "addkey" : "add", tab === "keys" ? "addkey" : "add", 0, "primary")) +
      "</div>";
  } else if (tab === "domains") h += ds.map(item).join("");
  else if (tab === "keys")
    h += state.keys
      .map(
        (k) =>
          '<div class="between line"><div><bdi>' +
          esc(k.label) +
          "</bdi><small>" +
          keyType(k) +
          " · " +
          t("linked") +
          " · " +
          ds.filter((d) => d.k === k.id).length +
          '</small></div><div class="row actions">' +
          btn("browse", "browse", k.id) +
          btn("rotate", "rotate", k.id) +
          btn("removeKey", "remove", k.id, "danger") +
          "</div></div>",
      )
      .join("");
  else
    h += state.logs
      .map(
        (l) =>
          '<div class="between line"><div><bdi>' +
          esc(l.name) +
          "</bdi><small>" +
          date(l.at) +
          '</small></div><span class="badge ' +
          l.status +
          '">' +
          esc(t(l.msg)) +
          "</span></div>",
      )
      .join("");
  const next =
    h +
    "</div>" +
    (tab === "domains" && ds.length ? '<p class="httpFoot">' + t("httpNote") + "</p>" : "");
  if (main.dataset.previous !== next) {
    main.innerHTML = next;
    main.dataset.previous = next;
  }
}
async function refresh() {
  const n = ++seq;
  try {
    const v = await api("state");
    if (n !== seq) return;
    state = v;
    if (v.view !== "dash") delete main.dataset.previous;
    render();
  } catch (e) {
    toast(e.message);
  }
}
const keyType = (k) => (k.kind === "global" ? "Global API Key" : "API Token");
function domainSourceHTML(d) {
  const value = d.source || "public";
  const choices = [
    ["public", t("autoPublic")],
    ["ip:", t("fixed")],
    ["dns:", t("follow")],
    ...state.interfaces.map((x) => [x.name, "Docker · " + x.name + " · " + x.addr]),
  ];
  if (!value.includes(":") && !choices.some(([k]) => k === value))
    choices.push([value, value + " · " + t("missingInterface")]);
  return (
    '<section class="domainSource"><label>' +
    t("source") +
    '<select id="domainSource">' +
    choices
      .map(([k, label]) =>
        option(esc(k), label, k.endsWith(":") ? value.startsWith(k) : value === k),
      )
      .join("") +
    '</select></label><label hidden id="valueLabel"><span id="valueTitle"></span><input dir="ltr" id="domainValue" autocomplete="off" spellcheck="false" maxlength="253"></label><p id="domainHint"></p><div id="domainAddress" role="status"></div></section>'
  );
}
function wireSource(d) {
  const pick = el("domainSource"),
    input = el("domainValue"),
    result = el("domainAddress"),
    form = el("editor");
  const draft = {
    "ip:": d.source?.startsWith("ip:") ? d.source.slice(3) : "",
    "dns:": d.source?.startsWith("dns:") ? d.source.slice(4) : "",
  };
  let revision = 0,
    timer;
  function update() {
    clearTimeout(timer);
    const n = ++revision,
      key = pick.value;
    if (key.endsWith(":")) draft[key] = input.value;
    form.chosenSource = key + (key.endsWith(":") ? input.value.trim() : "");
    result.className = "";
    result.textContent = "";
    if (key === "public") {
      result.textContent = state.ip || t("autoPublic");
      return;
    }
    if (key.endsWith(":") && !input.value.trim()) return;
    timer = setTimeout(async () => {
      if (el("editor") !== form) return;
      result.textContent = t("busy");
      try {
        const v = await api("previewSource", { source: form.chosenSource });
        if (n !== revision) return;
        result.textContent = v.addr + (v.private ? " · " + t("internalIP") : "");
        result.className = v.private ? "warn" : "good";
      } catch (e) {
        if (n === revision) {
          result.className = "warn";
          result.textContent = e.message;
        }
      }
    }, 400);
  }
  pick.onchange = () => {
    const key = pick.value;
    el("valueLabel").hidden = input.disabled = !key.endsWith(":");
    input.required = !input.disabled;
    el("valueTitle").textContent = key === "ip:" ? "IPv4" : t("sourceHost");
    input.placeholder = key === "ip:" ? "1.2.3.4" : "home.example.net";
    input.value = draft[key] || "";
    el("domainHint").textContent = t(
      key === "public"
        ? "autoHint"
        : key === "ip:"
          ? "fixedHint"
          : key === "dns:"
            ? "followHint"
            : "privateWarn",
    );
    update();
  };
  input.oninput = update;
  pick.onchange();
}
function subHTML() {
  return (
    "<label>" +
    t("recordKind") +
    '<select id="recordKind">' +
    option("root", t("rootMode")) +
    option("sub", t("subMode")) +
    '</select></label><section id="subBox" hidden><label>' +
    t("parent") +
    '<select id="parentZone" dir="ltr"></select></label><label>' +
    t("existingSub") +
    '<select id="existingSub"></select></label><label>' +
    t("subName") +
    '<input dir="ltr" id="subName" placeholder="home" autocomplete="off" maxlength="250"></label><small id="subInfo"></small><bdi id="fullName"></bdi></section>'
  );
}

function wirePicker(domain, rotate, id) {
  const f = el("editor"),
    pick = el("account"),
    secret = el("secret"),
    email = el("email"),
    host = el("hostname"),
    result = el("result"),
    preview = el("preview"),
    picker = el("picker"),
    zones = el("zones"),
    filter = el("filter"),
    probe = el("probe");
  let serial = 0,
    checkNo = 0,
    delay,
    watch,
    list = [];
  const active = () => el("editor") === f;
  const data = () => Object.fromEntries(new FormData(f));
  function mail(on) {
    el("mail").hidden = !on;
    email.disabled = !on;
  }
  const many = domain && !id && !rotate;
  const selectedZones = new Set();
  const usedNames = new Set(state.domains.filter((d) => d.id !== id).map((d) => d.name));
  const targetKind = el("recordKind"),
    parent = el("parentZone"),
    sub = el("subName"),
    existing = el("existingSub");
  let subSerial = 0;
  const isSub = () => targetKind?.value === "sub";
  function composeName() {
    if (!isSub()) return;
    const part = sub.value.trim().toLowerCase().replace(/\.$/, "");
    const suffix = parent.value;
    const name =
      part && suffix && part !== suffix && part !== "@"
        ? part.endsWith("." + suffix)
          ? part
          : part + "." + suffix
        : "";
    host.disabled = false;
    host.value = name;
    el("fullName").textContent = name;
    sub.setCustomValidity(!name ? t("enterSub") : usedNames.has(name) ? t("duplicate") : "");
    inspect();
  }
  async function listSubs() {
    const n = ++subSerial,
      base = parent.value;
    sub.value = "";
    existing.innerHTML = option("", t("createSub"));
    existing.disabled = true;
    composeName();
    el("subInfo").textContent = base ? t("busy") : t("choose");
    if (!base || !isSub()) return;
    try {
      const v = await api("subdomains", { ...data(), zone: base });
      if (!active() || n !== subSerial || !isSub()) return;
      for (const row of v.items) {
        const opt = new Option(row.name + " · " + row.type, row.name);
        opt.disabled =
          usedNames.has(row.name) || state.domains.some((d) => d.source === "dns:" + row.name);
        existing.add(opt);
      }
      existing.disabled = !v.items.length;
      el("subInfo").textContent = t("subHint");
    } catch (e) {
      if (active() && n === subSerial) el("subInfo").textContent = e.message;
    }
  }
  function targetChanged() {
    if (!targetKind) return;
    const base = parent.value || [...selectedZones][0],
      on = isSub();
    el("subBox").hidden = !on;
    el("picker").hidden = on || !list.length;
    el("manualHost").hidden = on;
    parent.disabled = sub.disabled = !on;
    parent.required = sub.required = on;
    if (on) {
      selectedZones.clear();
      updateSelection();
      parent.innerHTML = list
        .filter((z) => z.active)
        .map((z) => option(esc(z.name), z.name, z.name === base))
        .join("");
      listSubs();
    } else {
      subSerial++;
      host.value = "";
      preview.textContent = "";
      sub.setCustomValidity("");
      updateSelection();
      show();
    }
  }
  if (targetKind) {
    targetKind.onchange = targetChanged;
    parent.onchange = listSubs;
    sub.disabled = parent.disabled = existing.disabled = true;
    existing.onchange = () => {
      sub.value = existing.value ? existing.value.slice(0, -parent.value.length - 1) : "";
      composeName();
      if (!sub.value) sub.focus();
    };
    sub.oninput = () => {
      existing.value = "";
      composeName();
    };
  }

  const eligible = (z) =>
    z.active && !usedNames.has(z.name) && !state.domains.some((d) => d.source === "dns:" + z.name);
  const available = () =>
    list.filter((z) => eligible(z) && z.name.includes(filter.value.trim().toLowerCase()));
  const toggleAll = el("toggleAll"),
    clearAll = el("clearAll"),
    summary = el("selectedCount");
  const save = f.querySelector(".foot .primary");
  function updateSelection() {
    if (!many) return;
    const count = selectedZones.size;
    f.chosenNames = [...selectedZones];
    const matched = available();
    toggleAll.disabled = !matched.length;
    toggleAll.textContent = t(
      matched.length && matched.every((z) => selectedZones.has(z.name))
        ? "unselect"
        : filter.value.trim()
          ? "matching"
          : "selectAll",
    );
    clearAll.disabled = !count;
    summary.textContent = t("selected") + " · " + count;
    save.textContent = count ? t("addSelected") + " (" + count + ")" : t("save");
    host.required = !count && f.dataset.action !== "key";
    host.disabled = !!count;
    if (count) {
      host.value = "";
      preview.textContent = t("batchHint");
      preview.className = "";
      checkNo++;
    } else if (!host.value) preview.textContent = "";
    for (const b of zones.children) {
      if (!b.dataset.zone) continue;
      const on = selectedZones.has(b.dataset.zone);
      b.setAttribute("aria-pressed", String(on));
      b.querySelector("span").textContent = on ? "✓" : "＋";
    }
  }
  if (many) {
    toggleAll.onclick = () => {
      const matched = available(),
        remove = matched.every((z) => selectedZones.has(z.name));
      for (const z of matched) remove ? selectedZones.delete(z.name) : selectedZones.add(z.name);
      updateSelection();
    };
    clearAll.onclick = () => {
      selectedZones.clear();
      updateSelection();
    };
  }
  function show() {
    const q = filter.value.trim().toLowerCase();
    zones.replaceChildren();
    for (const z of list.filter((v) => v.name.includes(q))) {
      const used = usedNames.has(z.name);
      const b = document.createElement("button");
      b.type = "button";
      b.dir = "ltr";
      const name = document.createElement("bdi"),
        mark = document.createElement("span");
      name.textContent = z.name;
      mark.textContent = state.domains.some((d) => d.source === "dns:" + z.name)
        ? t("sourceHost")
        : !z.active
          ? t("inactive")
          : used
            ? t("linkedOne")
            : domain
              ? "＋"
              : "✓";
      b.append(name, mark);
      b.disabled = !domain || !eligible(z);
      if (!b.disabled) b.dataset.zone = z.name;
      b.onclick = () => {
        if (!many) {
          host.value = z.name;
          inspect();
          host.focus();
          return;
        }
        selectedZones.has(z.name) ? selectedZones.delete(z.name) : selectedZones.add(z.name);
        updateSelection();
        if (selectedZones.size === 1) {
          const selectedName = [...selectedZones][0],
            n = ++checkNo;
          api("inspect", { ...data(), name: selectedName })
            .then((v) => {
              if (active() && n === checkNo) {
                preview.textContent = t(v.record);
                preview.className = v.record === "conflict" ? "warn" : "good";
              }
            })
            .catch((e) => {
              if (active() && n === checkNo) {
                preview.className = "warn";
                preview.textContent = e.message;
              }
            });
        }
      };
      zones.appendChild(b);
    }
    if (!zones.childElementCount) zones.textContent = t("noMatch");
    updateSelection();
  }

  function inspect() {
    clearTimeout(watch);
    const n = ++checkNo;
    if (!host) return;
    preview.textContent = "";
    if (host.disabled || !host.value.includes(".") || !list.length) return;
    watch = setTimeout(async () => {
      if (!active() || n !== checkNo) return;
      preview.textContent = t("busy");
      try {
        const v = await api("inspect", data());
        if (active() && n === checkNo) {
          preview.className = v.record === "conflict" ? "warn" : "good";
          preview.textContent = t(v.record);
        }
      } catch (e) {
        if (active() && n === checkNo) {
          preview.className = "warn";
          preview.textContent = e.message;
        }
      }
    }, 450);
  }
  async function load() {
    if (!active()) return;
    clearTimeout(delay);
    const n = ++serial;
    probe.disabled = true;
    result.textContent = t("busy");
    result.className = "";
    try {
      const info = await api("discover", data());
      if (!active() || n !== serial) return;
      list = info.zones;
      for (const name of selectedZones)
        if (!list.some((z) => z.name === name && eligible(z))) selectedZones.delete(name);
      filter.value = "";
      picker.hidden = isSub();
      el("kind").textContent = keyType(info);
      result.textContent = t("visible") + " · " + list.length;
      result.className = "good";
      show();
      if (isSub()) targetChanged();
      else inspect();
    } catch (e) {
      if (!active() || n !== serial) return;
      if (accessErrors.includes(e.code)) el("accessHelp").open = true;
      if (e.code === "needEmail") {
        mail(true);
        el("kind").textContent = "Global API Key";
        email.focus();
      }
      result.textContent = e.message;
      result.className = "warn";
    } finally {
      if (n === serial) probe.disabled = false;
    }
  }
  function reset() {
    if (isSub()) {
      parent.innerHTML = "";
      sub.value = "";
      host.value = "";
      subSerial++;
      existing.innerHTML = "";
      sub.setCustomValidity(t("choose"));
    }
    selectedZones.clear();
    updateSelection();
    serial++;
    checkNo++;
    clearTimeout(delay);
    clearTimeout(watch);
    list = [];
    picker.hidden = true;
    probe.disabled = false;
    if (preview) preview.textContent = "";
    const fresh = !pick || pick.value === "new";
    el("fields").disabled = el("fields").hidden = !fresh;
    const v = secret.value
      .trim()
      .replace(/^['"]|['"]$/g, "")
      .replace(/^(?:authorization:\s*)?bearer\s+|^x-auth-key:\s*/i, "")
      .trim();
    const global = /^cfk_|^[a-f0-9]{37}$/i.test(v);
    mail(fresh && global);
    result.className = "";
    result.textContent = fresh ? t("hint") : "";
    el("kind").textContent = fresh
      ? global
        ? "Global API Key"
        : t("auto")
      : keyType(state.keys.find((k) => k.id === Number(pick.value)));
    if (!fresh) load();
    else if (v.length >= 32 && (!global || email.validity.valid)) delay = setTimeout(load, 700);
  }
  secret.oninput = reset;
  email.oninput = () => {
    selectedZones.clear();
    updateSelection();
    clearTimeout(delay);
    serial++;
    checkNo++;
    probe.disabled = false;
    picker.hidden = true;
    list = [];
    if (preview) preview.textContent = "";
    if (email.validity.valid) delay = setTimeout(load, 700);
  };
  if (pick) pick.onchange = reset;
  if (host) host.oninput = inspect;
  filter.oninput = show;
  probe.onclick = load;
  reset();
}

const switching = new Set();
function proxyToggle(d) {
  const p = d.proxy,
    on = p?.on,
    known = typeof on === "boolean";
  const label = t(!p ? "busy" : known ? (on ? "switchOn" : "switchOff") : "verifyStatus");
  const title =
    "Cloudflare Proxy · " +
    d.name +
    (p ? " · " + date(p.at) : "") +
    (p?.error ? " · " + t(p.error) : "");
  return (
    '<button type="button" dir="ltr" class="httpsSwitch proxySwitch ' +
    (!known ? "uncertain" : on ? "isOn" : "") +
    '" ' +
    (known ? 'role="switch" aria-checked="' + on + '"' : "") +
    ' data-a="proxy" data-id="' +
    d.id +
    '" aria-label="' +
    esc(title) +
    '" title="' +
    esc(title) +
    '"><span>Proxy</span><i aria-hidden="true"></i><span dir="auto">' +
    esc(label) +
    "</span></button>"
  );
}
async function toggleProxy(id) {
  const d = state.domains.find((x) => x.id === id);
  if (!d || dlg.open) return;
  const on = d.proxy?.on;
  if (typeof on !== "boolean") {
    try {
      const v = await api("proxyInfo", { id, rev: d.rev });
      toast(t(v.on ? "proxyOn" : "proxyOff"));
    } catch (e) {
      if (accessErrors.includes(e.code)) permissionPanel(id, false, e.code);
      else toast(e.message);
    }
    await refresh();
    return;
  }
  dlg.innerHTML =
    '<div class="between"><h2>Cloudflare Proxy</h2>' +
    btn("close", "cancel") +
    "</div><bdi>" +
    esc(d.name) +
    "</bdi><p>" +
    t(on ? "proxyExpose" : "proxyConfirm") +
    '</p><p class="warn" id="proxyError"></p><div class="row foot"><button type="button" class="primary" id="applyProxy">' +
    t(on ? "disableProxy" : "enableProxy") +
    "</button></div>";
  dlg.showModal();
  const submit = el("applyProxy");
  submit.onclick = async () => {
    submit.disabled = true;
    try {
      await api("proxySet", { id, rev: d.rev, enable: !on, confirm: true });
      if (!on && d.https === "pending") await api("httpsInfo", { id }).catch(() => {});
      if (el("applyProxy") === submit) dlg.close();
      toast(t(on ? "proxyOff" : "proxyOn"));
    } catch (e) {
      if (el("applyProxy") === submit) {
        el("proxyError").textContent = e.message;
        if (accessErrors.includes(e.code)) {
          dlg.close();
          setTimeout(() => permissionPanel(id, false, e.code), 60);
        }
      }
    } finally {
      await refresh();
    }
  };
}

function siteLink(d) {
  const url = "http://" + d.name + "/";
  return (
    '<a class="siteLink ltr" href="' +
    esc(url) +
    '" title="' +
    esc(url) +
    '" target="_blank" rel="noopener noreferrer">' +
    esc(d.name) +
    " ↗</a>"
  );
}

function httpsToggle(d) {
  const busy = switching.has(d.id),
    on = d.https === "on",
    unknown = d.https === "pending" || d.httpsIssue;
  const label = t(
    busy
      ? "busy"
      : d.httpsIssue === "ruleDenied"
        ? "accessNeeded"
        : unknown
          ? "verifyStatus"
          : on
            ? "switchOn"
            : "switchOff",
  );
  const role = unknown ? "" : 'role="switch" aria-checked="' + on + '"';
  return (
    '<button type="button" dir="ltr" class="httpsSwitch ' +
    (unknown ? "uncertain" : on ? "isOn" : "") +
    '" ' +
    role +
    ' data-a="https" data-id="' +
    d.id +
    '" aria-label="' +
    esc(t("httpsTitle") + " · " + d.name + (unknown ? " · " + label : "")) +
    '" title="' +
    esc(t(unknown ? "retryHTTPS" : on ? "httpsDisable" : "httpsEnable")) +
    '" ' +
    (busy ? 'disabled aria-busy="true"' : "") +
    '><span>HTTPS</span><i aria-hidden="true"></i><span dir="auto">' +
    esc(label) +
    "</span></button>"
  );
}
async function toggleHTTPS(id) {
  const d = state.domains.find((x) => x.id === id);
  if (!d || switching.has(id)) return;
  switching.add(id);
  render();
  try {
    const v = await api("httpsInfo", { id });
    if (d.httpsIssue || v.mode !== d.https || v.name !== d.name) {
      if (v.mode === "pending") await showHTTPS(id, v);
      else toast(t(v.mode === "on" ? "httpsOn" : "httpsOff"));
      return;
    }
    if (v.mode === "pending" || (v.mode === "off" && (!v.proxy || !v.canEnable))) {
      await showHTTPS(id, v);
      return;
    }
    const result = await api("httpsSet", {
      id,
      name: v.name,
      mode: v.mode,
      proxy: v.proxy,
      enable: v.mode === "off",
      allowProxy: false,
    });
    toast(t(result.mode === "on" ? "httpsOn" : "httpsOff"));
  } catch (e) {
    if (accessErrors.includes(e.code)) permissionPanel(id);
    else toast(e.message);
  } finally {
    switching.delete(id);
    await refresh();
    render();
  }
}
const accessErrors = [
  "dnsRead",
  "dnsEdit",
  "tokenDenied",
  "denied",
  "zoneMissing",
  "emptyZones",
  "proxyFailed",
  "ruleDenied",
];
// Public Cloudflare permission group IDs for the token creation wizard.
function tokenURL(https) {
  const groups = [
    { key: "c8fed203ed3043cba015a93ad1616f1f", type: "read" },
    { key: "4755a26eedb94da69e1066d98aa820be", type: "edit" },
  ];
  if (https) groups.push({ key: "74e1036f577a48528b78d2413b40538d", type: "edit" });
  return (
    "https://dash.cloudflare.com/?to=/:account/api-tokens&permissionGroupKeys=" +
    encodeURIComponent(JSON.stringify(groups)) +
    "&name=" +
    encodeURIComponent(https ? "Madar DNS + HTTPS" : "Madar DNS")
  );
}
function accessLinks(https = false) {
  return (
    '<div class="accessLinks"><label class="agree"><input type="checkbox" class="askHttps" ' +
    (https ? "checked" : "") +
    "> " +
    t("includeHTTPS") +
    '</label><div dir="ltr" class="scopeList">Zone → Zone → Read<br>Zone → DNS → Edit<div ' +
    (https ? "" : "hidden") +
    ">Zone → Dynamic URL Redirects → Edit</div></div><p>" +
    t("scopeHelp") +
    '</p><a class="makeToken" href="' +
    esc(tokenURL(https)) +
    '" target="_blank" rel="noopener noreferrer">' +
    t("newRequest") +
    ' ↗</a><div class="row actions"><a href="https://dash.cloudflare.com/profile/api-tokens" target="_blank" rel="noopener noreferrer">' +
    t("userTokens") +
    ' ↗</a><a href="https://dash.cloudflare.com/?to=/:account/api-tokens" target="_blank" rel="noopener noreferrer">' +
    t("accountTokens") +
    " ↗</a></div></div>"
  );
}
document.addEventListener("change", (e) => {
  if (!e.target.matches(".askHttps")) return;
  const x = e.target.closest(".accessLinks");
  x.querySelector(".scopeList div").hidden = !e.target.checked;
  x.querySelector(".makeToken").href = tokenURL(e.target.checked);
});
let returnCheck;
dlg.addEventListener("click", (e) => {
  const link = e.target.closest(".accessLinks a");
  if (!link) return;
  const panel = el("securePanel"),
    editor = el("editor");
  returnCheck = () => {
    if (!dlg.open) return;
    if (link.classList.contains("makeToken")) {
      if (editor && el("editor") === editor) {
        if (el("account") && el("account").value !== "new") {
          el("account").value = "new";
          el("account").onchange();
        }
        el("secret").focus();
      } else if (panel && el("securePanel") === panel) el("newAccess").focus();
    } else if (panel && el("securePanel") === panel) el("recheckHTTPS").click();
    else if (
      editor &&
      el("editor") === editor &&
      (el("secret").value || (el("account")?.value !== "new" && el("account")))
    )
      el("probe").click();
  };
});
window.addEventListener("focus", () => {
  const cb = returnCheck;
  returnCheck = null;
  cb?.();
});
function permissionPanel(id, https = true, reason) {
  const d = state.domains.find((x) => x.id === id);
  if (!d || dlg.open) return;
  dlg.innerHTML =
    '<div class="between"><h2>' +
    t("askAccess") +
    "</h2>" +
    btn("close", "cancel") +
    '</div><div id="securePanel"><bdi>' +
    esc(d.name) +
    '</bdi><p class="warn">' +
    esc(t(https ? "ruleDenied" : reason || d.msg)) +
    "</p>" +
    accessLinks(https) +
    "<label>" +
    t("pasteNew") +
    '<input dir="ltr" type="password" id="newAccess" autocomplete="new-password"></label><p id="accessMsg" role="status">' +
    t("readTest") +
    '</p><div class="row foot"><button id="recheckHTTPS">' +
    t("retryHTTPS") +
    '</button><button id="attachToken" class="primary" disabled>' +
    t("attach") +
    "</button></div></div>";
  dlg.showModal();
  if (https) el("securePanel").querySelector(".askHttps").disabled = true;
  const retry = el("recheckHTTPS"),
    attach = el("attachToken"),
    field = el("newAccess"),
    status = el("accessMsg");
  field.oninput = () => (attach.disabled = !field.value.trim());
  async function doCheck(replace) {
    retry.disabled = attach.disabled = field.disabled = true;
    status.textContent = t("busy");
    try {
      if (replace) {
        await api("bindAccess", {
          id,
          rev: d.rev,
          apiKey: field.value,
          https: el("securePanel").querySelector(".askHttps").checked || https,
        });
        if (https) await api("httpsInfo", { id });
      } else if (https) await api("httpsInfo", { id });
      else await api("inspect", { key: d.k, name: d.name });
      if (el("recheckHTTPS") === retry) {
        dlg.close();
        toast(t(replace ? "bound" : "readOK"));
      }
    } catch (e) {
      status.className = "warn";
      status.textContent = e.message;
      retry.disabled = field.disabled = false;
      field.oninput();
    } finally {
      await refresh();
    }
  }
  retry.onclick = () => doCheck(false);
  attach.onclick = () => doCheck(true);
}

async function showHTTPS(id, initial) {
  dlg.innerHTML =
    '<div class="between"><h2>' +
    t("httpsTitle") +
    "</h2>" +
    btn("close", "cancel") +
    '</div><div id="securePanel"><p>' +
    t("busy") +
    "</p></div>";
  const box = el("securePanel");
  dlg.showModal();
  const live = () => dlg.open && el("securePanel") === box;
  function draw(v) {
    if (!live()) return;
    const on = v.mode === "on";
    box.innerHTML =
      '<div class="changeBox"><bdi>' +
      esc(v.name) +
      "</bdi><br><strong>" +
      t(on ? "httpsOn" : v.rule ? "httpsPending" : "httpsOff") +
      "</strong><br><small>Cloudflare Proxy · " +
      (v.proxy ? "ON" : "OFF") +
      "</small></div><p>" +
      t("httpsDesc") +
      "</p><p>" +
      t("httpsCert") +
      "</p>" +
      (v.rule ? "<p>" + t("httpsRemoveNote") + "</p>" : "") +
      (!on && !v.canEnable ? '<p class="warn">' + t("httpsUnavailable") + "</p>" : "") +
      (!on && v.canEnable && !v.proxy
        ? '<label class="agree"><input id="allowProxy" type="checkbox">' +
          t("proxyConfirm") +
          "</label>"
        : "") +
      '<p class="warn" role="alert" id="secureError"></p><div class="row foot">' +
      (v.rule
        ? '<button id="disableHTTPS" class="danger">' + t("httpsDisable") + "</button>"
        : "") +
      (!on && v.canEnable
        ? '<button id="enableHTTPS" class="primary">' + t("httpsEnable") + "</button>"
        : "") +
      "</div>";
    const enable = el("enableHTTPS"),
      disable = el("disableHTTPS"),
      allow = el("allowProxy");
    if (allow) {
      enable.disabled = true;
      allow.onchange = () => (enable.disabled = !allow.checked);
    }
    async function save(value) {
      for (const x of [enable, disable, allow]) if (x) x.disabled = true;
      el("secureError").textContent = t("busy");
      try {
        const updated = await api("httpsSet", {
          id,
          name: v.name,
          mode: v.mode,
          proxy: v.proxy,
          enable: value,
          allowProxy: allow?.checked === true,
        });
        if (live()) dlg.close();
        toast(t(updated.mode === "on" ? "httpsOn" : "httpsOff"));
        await refresh();
      } catch (e) {
        if (live() && accessErrors.includes(e.code)) {
          dlg.close();
          setTimeout(() => permissionPanel(id), 60);
        } else if (live()) {
          el("secureError").textContent = e.message;
          if (disable) disable.disabled = false;
          if (allow) allow.disabled = false;
          if (enable) enable.disabled = !!allow && !allow.checked;
        }
        await refresh();
      }
    }
    if (enable) enable.onclick = () => save(true);
    if (disable) disable.onclick = () => save(false);
  }
  try {
    draw(initial || (await api("httpsInfo", { id })));
    await refresh();
  } catch (e) {
    if (live()) {
      box.textContent = e.message;
      box.className = "warn";
    }
  }
}

async function review(id) {
  const d = state.domains.find((x) => x.id === id);
  if (!d) return;
  dlg.innerHTML =
    '<div class="between"><h2>' +
    t("fix") +
    "</h2>" +
    btn("close", "cancel") +
    '</div><p id="reviewBody">' +
    t("busy") +
    "</p>";
  const area = el("reviewBody");
  dlg.showModal();
  try {
    const v = await api("review", { id });
    if (el("reviewBody") !== area || !dlg.open) return;
    area.innerHTML =
      "<bdi>" +
      esc(v.name) +
      '</bdi><span class="changeBox" dir="ltr">CNAME → ' +
      esc(v.target) +
      "<br>A → " +
      esc(v.addr) +
      "<br>Proxy: " +
      (v.proxied ? "ON" : "OFF") +
      "</span>" +
      t("impact") +
      '<label class="agree"><input id="agree" type="checkbox">' +
      t("approve") +
      '</label><button type="button" class="primary" id="convert" disabled>' +
      t("convert") +
      "</button>";
    const submit = el("convert"),
      agree = el("agree");
    agree.onchange = () => {
      submit.disabled = !agree.checked;
    };
    submit.onclick = async () => {
      if (!agree.checked) return;
      submit.disabled = agree.disabled = true;
      try {
        await api("convert", { id, proof: v.proof, confirm: true });
        if (el("reviewBody") === area) dlg.close();
        toast(t("converted"));
        await refresh();
      } catch (e) {
        area.className = "warn";
        area.textContent = e.message;
      }
    };
  } catch (e) {
    area.className = "warn";
    area.textContent = e.message;
  }
}

// Selection persists when the search hides previously checked domains.
function domainPicker() {
  const ds = state.domains;
  const d = {
    id: 0,
    name: "",
    tg_enabled: 1,
    tg_mask: ds.every((x) => x.tg_mask === ds[0].tg_mask) ? ds[0].tg_mask : 31,
  };
  preferencePanel(d);
  const f = el("prefs");
  f.querySelector("h2").textContent = t("bulkTG");
  f.querySelector(".prefMain").lastChild.textContent = t("tgSelected");
  f.querySelector("bdi").outerHTML =
    '<div id="tgChoose"><input type="search" aria-label="' +
    t("tgSearch") +
    '" placeholder="' +
    t("tgSearch") +
    '" id="tgSearch">' +
    '<div class="row">' +
    btn("tgAll", "selectAll") +
    btn("tgMatch", "matching") +
    btn("tgNone", "clear") +
    "</div>" +
    '<div id="tgRows">' +
    ds
      .map(
        (x) =>
          '<label><input type="checkbox" value="' +
          x.id +
          '"><bdi>' +
          esc(x.name) +
          "</bdi><small>" +
          t(x.tg_enabled ? "switchOn" : "switchOff") +
          "</small></label>",
      )
      .join("") +
    "</div>" +
    '<small id="tgEmpty" hidden>' +
    t("noMatch") +
    '</small><p id="tgExplain"></p></div>';
  const boxes = Array.from(el("tgRows").querySelectorAll("input"));
  const submit = f.querySelector(".primary");
  function count() {
    f.targets = ds
      .filter((x, i) => boxes[i].checked)
      .map((x) => ({ id: x.id, name: x.name, enabled: x.tg_enabled, mask: x.tg_mask }));
    submit.disabled = !f.targets.length;
    submit.textContent =
      t("tgApply") + " · " + "\u2066" + f.targets.length + " / " + ds.length + "\u2069";
    el("tgExplain").textContent = t(el("prefOn").checked ? "tgOverwrite" : "tgMute");
  }
  el("tgRows").onchange = count;
  el("prefOn").addEventListener("change", count);
  el("tgSearch").oninput = () => {
    const q = el("tgSearch").value.trim().toLowerCase();
    boxes.forEach((x, i) => (x.parentElement.hidden = !ds[i].name.includes(q)));
    el("tgEmpty").hidden = boxes.some((x) => !x.parentElement.hidden);
  };
  el("tgChoose").onclick = (e) => {
    const a = e.target.dataset.a;
    if (!["tgAll", "tgMatch", "tgNone"].includes(a)) return;
    e.stopPropagation();
    for (const x of boxes)
      if (a !== "tgMatch" || !x.parentElement.hidden) x.checked = a !== "tgNone";
    count();
  };
  f.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && e.target === el("tgSearch")) e.preventDefault();
  });
  count();
  el("tgSearch").focus();
}

// Require explicit consent before a certificate is issued or renewed.
async function certPanel(d, action = "npInfo", extra = {}) {
  const base = { id: d.id, name: d.name };
  const header =
    '<div class="between"><h2>SSL · <bdi>' +
    esc(d.name) +
    "</bdi></h2>" +
    btn("close", "cancel") +
    "</div>";
  dlg.innerHTML = header + "<p>" + t("busy") + "</p>";
  if (!dlg.open) dlg.showModal();
  const anchor = dlg.firstChild;
  const show = (h) => {
    if (anchor === dlg.firstChild && dlg.open) dlg.innerHTML = header + h;
  };
  let v;
  try {
    v = await api(action, { ...base, ...extra });
  } catch (e) {
    show('<p class="warn">' + esc(e.message) + "</p>" + btn("npExit", "npAgain", d.id));
    return;
  }
  if (v.login)
    return show(
      '<form id="nLogin" data-id="' +
        d.id +
        '"><p>' +
        t("npHint") +
        "</p><small>" +
        esc(v.manager) +
        '</small><label>Email<input name="email" type="email" dir="ltr" required autocomplete="off"></label><label>' +
        t("password") +
        '<input name="password" type="password" autocomplete="off" required></label><label>' +
        t("npOTP") +
        '<input name="otp" dir="ltr" autocomplete="one-time-code"></label><div class="foot"><button class="primary">' +
        t("login") +
        "</button></div></form>",
    );
  const x = v.options.find((o) => o.id === v.current);
  const cert = (o) => "#" + o.id + " · " + o.names.join(", ") + " · " + o.expiry.slice(0, 10);
  let h = "<p>Nginx Proxy Manager · " + esc(v.names.join(", ")) + "</p>";
  if (v.done) h += '<div class="changeBox">' + t("npDone") + "</div>";
  if (x) h += "<p><bdi>" + esc(cert(x)) + "</bdi></p><p>" + t("npAuto") + "</p>";
  if (v.action === "manual") h += "<p>" + t("npManual") + "</p>";
  else if (!v.done) {
    h +=
      '<form id="nAction" data-id="' +
      d.id +
      '"><input type="hidden" name="stamp" value="' +
      v.stamp +
      '"><input type="hidden" name="operation" value="' +
      v.action +
      '">';
    if (v.action === "attach")
      h +=
        '<select name="cert">' +
        v.options
          .filter((o) => Date.parse(o.expiry.replace(" ", "T") + "Z") > Date.now())
          .map((o) => option(o.id, cert(o), false))
          .join("") +
        "</select>";
    if (v.action === "issue")
      h +=
        "<p>" +
        t("npHttp") +
        '</p><label class="np"><input type="checkbox" name="terms" required>' +
        t("npTerms") +
        ' <a href="https://letsencrypt.org/repository/" target="_blank" rel="noreferrer">Let’s Encrypt</a></label>';
    if (v.action === "renew") h += "<p>" + t("npShared") + "</p>";
    h +=
      '<label class="np"><input type="checkbox" name="confirmed" required>' +
      t("npConfirm") +
      '</label><div class="foot"><button class="primary">' +
      t("np" + v.action) +
      "</button></div></form>";
  }
  show(h + btn("npExit", "npDisconnect", d.id));
}

function domainTelegram(d) {
  const on = state.tg && d.tg_enabled;
  return (
    '<button type="button" class="tgDomain ' +
    (on ? "active" : "") +
    '" data-a="prefs" data-id="' +
    d.id +
    '">' +
    t("tg") +
    " · " +
    t(!state.tg ? "tgSetup" : on ? "switchOn" : "switchOff") +
    "</button>"
  );
}
function preferencePanel(d) {
  const choices = ["tgDNS", "tgCert", "tgHTTP", "tgHTTPS", "tgRecovery", "tgIP"];
  dlg.innerHTML =
    '<form id="prefs" data-id="' +
    d.id +
    '"><div class="between"><h2>' +
    t("tg") +
    "</h2>" +
    btn("close", "cancel") +
    "</div><bdi>" +
    esc(d.name) +
    "</bdi>" +
    '<label class="prefMain"><input id="prefOn" type="checkbox" role="switch" ' +
    (d.tg_enabled ? "checked" : "") +
    ">" +
    t("tgThis") +
    "</label>" +
    '<fieldset id="prefKinds">' +
    choices
      .map(
        (key, i) =>
          '<label><input type="checkbox" value="' +
          (1 << i) +
          '" ' +
          (d.tg_mask & (1 << i) ? "checked" : "") +
          ">" +
          t(key) +
          "</label>",
      )
      .join("") +
    "</fieldset>" +
    "<small>" +
    t("tgHint") +
    '</small><p class="warn" role="alert"></p><div class="foot"><button class="primary">' +
    t("save") +
    "</button></div></form>";
  el("prefs").hostName = d.name;
  el("prefOn").onchange = () => {
    el("prefKinds").disabled = !el("prefOn").checked;
  };
  el("prefOn").onchange();
  dlg.showModal();
}

function telegramPanel() {
  const v = state.tg;
  const pair = Array.from(crypto.getRandomValues(new Uint8Array(8)), (n) =>
    n.toString(16).padStart(2, "0"),
  ).join("");
  dlg.innerHTML =
    '<form id="telegram"><div class="between"><h2>' +
    t("tg") +
    "</h2>" +
    btn("close", "cancel") +
    "</div><p>" +
    t("tgIntro") +
    "</p>" +
    (v
      ? '<div class="changeBox">' +
        t("tgSent") +
        " · " +
        date(v.sent) +
        "<br>" +
        t("tgQueue") +
        " · " +
        v.count +
        (v.err ? '<p class="warn">' + t(v.err) + "</p>" : "") +
        "</div>"
      : "") +
    "<p>" +
    t("tgCreate") +
    ' <a href="https://t.me/BotFather" target="_blank" rel="noopener noreferrer">@BotFather</a></p>' +
    '<label>Bot Token<input type="password" name="token" dir="ltr" autocomplete="new-password" ' +
    (v ? 'placeholder="' + t("tgKeep") + '"' : "required") +
    "></label>" +
    '<label>Chat ID<input name="chat" dir="ltr" autocomplete="off" value="' +
    esc(v?.chat) +
    '"></label>' +
    "<small>" +
    t("tgLink") +
    '</small><input type="hidden" name="pair" value="' +
    pair +
    '"><input dir="ltr" readonly aria-label="Telegram" value="/start ' +
    pair +
    '">' +
    "<label>" +
    t("tgLang") +
    '<select name="lang">' +
    ["en", "ar", "fr"]
      .map((l, i) => option(l, ["English", "العربية", "Français"][i], l === (v?.lang || lang)))
      .join("") +
    "</select></label>" +
    '<p class="warn" role="alert"></p><div class="foot">' +
    (v ? btn("tgOff", "tgOff", 0, "danger") : "") +
    '<button class="primary">' +
    t("tgSave") +
    "</button></div></form>";
  const field = dlg.querySelector("input[readonly]");
  field.onclick = () => field.select();
  dlg.showModal();
}

function modal(action, id, chosen) {
  const d = state.domains.find((x) => x.id === id) || {},
    domain = ["save", "key"].includes(action),
    rotate = action === "rotate",
    remove = ["delete", "removeKey"].includes(action);
  const [n, u] = duration(d.minutes || 5);
  const title = remove
    ? "remove"
    : action === "key"
      ? "addkey"
      : domain
        ? id
          ? "modify"
          : "add"
        : rotate
          ? "rotate"
          : "addkey";
  let h =
    '<form id="editor" data-action="' +
    action +
    '" data-id="' +
    id +
    '"><div class="between"><h2>' +
    t(title) +
    '</h2><button type="button" class="close" data-a="close" aria-label="' +
    t("cancel") +
    '">×</button></div>';
  if (action === "delete" && d.https !== "off") h += '<p class="warn">' + t("httpsKeep") + "</p>";
  if (remove)
    h +=
      "<p>" +
      t("confirm") +
      "</p><bdi>" +
      esc(action === "delete" ? d.name : state.keys.find((k) => k.id === id)?.label) +
      "</bdi>";
  else {
    if (action === "save")
      h +=
        "<label>" +
        t("key") +
        '<select name="key" id="account">' +
        state.keys
          .map((k) => option(k.id, k.label + " · " + keyType(k), k.id === (chosen || d.k)))
          .join("") +
        option("new", "＋ " + t("new")) +
        "</select></label>";
    else h += '<input type="hidden" name="key" value="new">';
    const prev = rotate ? state.keys.find((k) => k.id === id) : null;
    h +=
      '<fieldset id="fields"><label>API Token / Global API Key<input type="password" name="apiKey" id="secret" required dir="ltr" autocomplete="new-password" maxlength="512"></label><label id="mail" hidden>' +
      t("label") +
      '<input id="email" type="email" name="email" disabled required dir="ltr" autocomplete="off" value="' +
      esc(prev?.email) +
      '" placeholder="admin@example.com"></label><label>' +
      t("alias") +
      '<input name="alias" maxlength="100" value="' +
      esc(prev && prev.label !== prev.email ? prev.label : "") +
      '"></label></fieldset>';
    h +=
      '<details id="accessHelp"><summary>' +
      t("askAccess") +
      "</summary>" +
      accessLinks(false) +
      "</details>";
    if (domain && !id) h += subHTML();
    h +=
      '<div class="between discovery"><strong id="kind"></strong><button type="button" id="probe">' +
      t("discover") +
      '</button></div><p id="result" role="status"></p><div id="picker" hidden><input type="search" id="filter" placeholder="' +
      t("search") +
      '">' +
      (domain && !id
        ? '<div class="row batch"><button type="button" id="toggleAll"></button><button type="button" id="clearAll">' +
          t("clear") +
          '</button><small id="selectedCount"></small></div>'
        : "") +
      '<div id="zones"></div><small>' +
      t("readOnly") +
      "</small></div>";
    if (domain)
      h +=
        '<label id="manualHost">' +
        t(id ? "name" : "manual") +
        '<input name="name" id="hostname" dir="ltr" placeholder="home.example.com" required maxlength="253" value="' +
        esc(d.name) +
        '"></label><p id="preview" role="status"></p>';

    if (domain)
      h +=
        domainSourceHTML(d) +
        "<label>" +
        t("freq") +
        '<span class="pair"><input name="amount" type="number" min="1" max="525600" required value="' +
        n +
        '"><select name="unit" aria-label="' +
        t("freq") +
        '">' +
        [
          [1, "min"],
          [60, "hr"],
          [1440, "day"],
        ]
          .map(([v, k]) => option(v, t(k), u === v))
          .join("") +
        "</select></span></label><label>" +
        t("mode") +
        '<select name="mode">' +
        option("change", t("change")) +
        option("always", t("always"), d.mode === "always") +
        "</select></label><p>" +
        t("note") +
        "</p>";
  }
  dlg.innerHTML =
    h +
    '<p class="warn" role="alert"></p><div class="row foot">' +
    (domain && id ? btn("delete", "remove", id, "danger") : "") +
    btn("close", "cancel") +
    '<button class="' +
    (remove ? "danger" : "primary") +
    '">' +
    t(remove ? "remove" : "save") +
    "</button></div></form>";
  if (!remove) wirePicker(domain, rotate, id);
  if (domain) wireSource(d);
  if (!dlg.open) dlg.showModal();
}
document.addEventListener("click", async (e) => {
  const b = e.target.closest("button[data-a]");
  if (!b) return;
  const a = b.dataset.a,
    id = Number(b.dataset.id);
  if (["domains", "keys", "ping", "logs"].includes(a)) {
    tab = a;
    render();
    return;
  }
  if (a === "access") {
    permissionPanel(id, false);
    return;
  }
  if (a === "np" || a === "npExit") {
    const d = state.domains.find((x) => x.id === id);
    if (a === "np") await certPanel(d);
    else {
      await api("npExit", { id, name: d.name }).catch(() => {});
      dlg.close();
    }
    return;
  }
  if (a === "bulkTG") {
    if (!state.tg) telegramPanel();
    else domainPicker();
    return;
  }
  if (a === "prefs") {
    if (!state.tg) telegramPanel();
    else preferencePanel(state.domains.find((d) => d.id === id));
    return;
  }
  if (a === "tg") {
    telegramPanel();
    return;
  }
  if (a === "tgOff") {
    if (confirm(t("tgConfirm"))) {
      try {
        await api("tgOff");
        dlg.close();
        await refresh();
      } catch (e) {
        toast(e.message);
      }
    }
    return;
  }
  if (a === "sslAlerts") {
    await allowCertAlerts();
    return;
  }
  if (a === "sslJump") {
    tab = "domains";
    render();
    const row = el("domain-" + id);
    if (row) {
      row.scrollIntoView({ behavior: "smooth", block: "center" });
      row.classList.add("focusCert");
      setTimeout(() => row.classList.remove("focusCert"), 2500);
    }
    return;
  }
  if (a === "proxy") {
    await toggleProxy(id);
    return;
  }
  if (a === "https") {
    await toggleHTTPS(id);
    return;
  }
  if (a === "review") {
    await review(id);
    return;
  }
  if (a === "network") {
    await networkPanel();
    return;
  }
  if (a === "diagnose") {
    if (testing) return;
    const port = el("tlsPort");
    if (!port.reportValidity() || !Number(port.value)) {
      toast(t("invalid"));
      return;
    }
    tlsPort = Number(port.value);
    localStorage.setItem("madarTlsPort", String(tlsPort));
    testing = true;
    lastProbe = null;
    render();
    try {
      const v = await api("diagnose", { id: selected, port: tlsPort });
      lastProbe = { ...v, at: Math.floor(Date.now() / 1000) };
    } catch (e) {
      toast(e.message);
    } finally {
      testing = false;
      render();
    }
    return;
  }
  if (a === "close") {
    dlg.close();
    return;
  }
  if (a === "browse") {
    modal("save", 0, id);
    return;
  }
  if (["check", "toggle"].includes(a)) {
    try {
      await api(a, { id });
      await refresh();
    } catch (e) {
      toast(e.message);
    }
    return;
  }
  modal({ add: "save", edit: "save", addkey: "key" }[a] || a, id);
});
document.addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = e.target,
    data = Object.fromEntries(new FormData(f)),
    button = f.querySelector("button:not([type=button])");
  button.disabled = true;
  try {
    if (["nLogin", "nAction"].includes(f.id)) {
      const d = state.domains.find((x) => x.id === Number(f.dataset.id));
      await certPanel(d, f.id === "nLogin" ? "npLogin" : "npApply", {
        ...data,
        confirmed: data.confirmed === "on",
        terms: data.terms === "on",
      });
      return;
    }
    if (f.id === "prefs") {
      const mask = Array.from(f.querySelectorAll("#prefKinds input:checked")).reduce(
        (v, x) => v | Number(x.value),
        0,
      );
      const v = await api("prefs", {
        id: Number(f.dataset.id),
        name: f.hostName,
        targets: f.targets,
        enabled: el("prefOn").checked,
        mask,
      });
      dlg.close();
      toast(t("saved") + " · " + v.count);
    } else if (f.id === "telegram") {
      await api("tgSave", data);
      dlg.close();
      toast(t("tgOn"));
    } else if (f.id === "auth") {
      if (state.view === "setup" && data.password !== data.repeat) throw Error(t("mismatch"));
      await api(state.view, { password: data.password });
      tab = "domains";
      delete main.dataset.previous;
    } else if (f.id === "firstKey") {
      await api("key", { key: "new", apiKey: data.apiKey, email: data.email, alias: data.alias });
      f.reset();
      tab = "domains";
      delete main.dataset.previous;
      await refresh();
      if (state.keys?.length && !dlg.open) modal("save", 0, state.keys.at(-1).id);
      return;
    } else {
      data.id = Number(f.dataset.id);
      data.minutes = Number(data.amount) * Number(data.unit);
      const batch = f.chosenNames?.length > 0;
      if (f.chosenSource) data.source = f.chosenSource;
      if (
        el("recordKind")?.value === "sub" &&
        (!data.name || !data.name.endsWith("." + el("parentZone").value))
      )
        throw Error(t("enterSub"));
      if (batch) data.names = f.chosenNames;
      const resp = await api(
        batch
          ? "batch"
          : f.dataset.action === "key" && data.name?.trim()
            ? "save"
            : f.dataset.action,
        data,
      );
      if (batch || data.name?.trim()) tab = "domains";
      dlg.close();
      toast(
        batch
          ? t("batchAdded") +
              " · " +
              resp.added +
              (resp.skipped ? " / " + t("skippedExisting") + " " + resp.skipped : "")
          : t("saved"),
      );
    }
    await refresh();
  } catch (err) {
    if (accessErrors.includes(err.code) && el("accessHelp")) el("accessHelp").open = true;
    if (err.code === "needEmail" && el("mail")) {
      el("mail").hidden = false;
      el("email").disabled = false;
      el("email").focus();
    }
    f.querySelector(".warn").textContent = err.message;
  } finally {
    button.disabled = false;
  }
});
dlg.onclose = () => {
  returnCheck = null;
  dlg.replaceChildren();
};
el("lang").onchange = (e) => {
  lang = e.target.value;
  localStorage.setItem("madarLanguage", lang);
  render();
};
el("out").onclick = async () => {
  try {
    await api("logout");
    location.reload();
  } catch (e) {
    toast(e.message);
  }
};
setInterval(() => {
  if (document.hidden && state.view === "dash" && wantsAlerts()) refresh();
}, 60000);
refresh();
setInterval(() => {
  if ((!state.view || state.view === "dash") && !dlg.open && !document.hidden) refresh();
}, 5000);
