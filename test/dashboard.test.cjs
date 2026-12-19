// Copyright (C) 2026 Madar DDNS Contributors
// SPDX-License-Identifier: GPL-3.0-only
const test = require("node:test");
const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const { once } = require("node:events");
const { mkdtempSync, rmSync } = require("node:fs");
const path = require("node:path");
const os = require("node:os");

// Run an isolated worker on an ephemeral loopback port. Block outbound requests.
const fixture = [
  "process.getuid = () => 1000",
  "global.fetch = async () => { throw Error('offline test') }",
  "const proto = require('node:http').Server.prototype",
  "const listen = proto.listen",
  "proto.listen = function () { return listen.call(this, 0, '127.0.0.1', () => process.send(this.address().port)) }",
  "require('./src/server.cjs')",
].join(";\n");

test(
  "first run, origin protection, authentication and persistence",
  { timeout: 20000 },
  async (t) => {
    const dir = mkdtempSync(path.join(os.tmpdir(), "madar-test-"));
    let child;
    async function stop() {
      if (child && child.exitCode === null && child.signalCode === null) {
        const done = once(child, "exit");
        child.kill();
        await done;
      }
    }
    t.after(async () => {
      await stop();
      rmSync(dir, { recursive: true, force: true });
    });
    async function start() {
      child = spawn(process.execPath, ["-e", fixture], {
        cwd: path.resolve(__dirname, ".."),
        env: { ...process.env, DATA_DIR: dir, MADAR_ORIGIN: "", NPM_URL: "" },
        stdio: ["ignore", "ignore", "inherit", "ipc"],
      });
      const [port] = await Promise.race([
        once(child, "message"),
        once(child, "exit").then(() => {
          throw Error("Worker stopped before startup");
        }),
      ]);
      return "http://127.0.0.1:" + port;
    }
    let base = await start();
    const api = (action, body = {}, headers = {}) =>
      fetch(base + "/api", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Madar": "1",
          Origin: base,
          ...headers,
        },
        body: JSON.stringify({ action, ...body }),
      });
    assert.match(
      await (await fetch(base + "/")).text(),
      /Madar DDNS Contributors/,
    );
    assert.match(
      await (await fetch(base + "/license")).text(),
      /GNU GENERAL PUBLIC LICENSE/,
    );
    assert.equal((await fetch(base + "/master.key")).status, 404);
    assert.equal((await (await api("state")).json()).view, "setup");
    const password = require("node:crypto").randomUUID();
    assert.equal(
      (
        await api(
          "setup",
          { password },
          { Origin: "https://unrelated.example" },
        )
      ).status,
      403,
    );
    const response = await api("setup", { password });
    assert.equal(response.status, 200);
    const Cookie = response.headers.get("set-cookie").split(";")[0];
    assert.equal(
      (await (await api("state", {}, { Cookie })).json()).view,
      "dash",
    );
    await stop();
    base = await start();
    assert.equal(
      (await (await api("state", {}, { Cookie })).json()).view,
      "login",
    );
    assert.equal((await api("login", { password })).status, 200);
  },
);
