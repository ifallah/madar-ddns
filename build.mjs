// Copyright (C) 2026 Madar DDNS Contributors
// SPDX-License-Identifier: GPL-3.0-only
// Produce both standalone Compose variants using only the Node.js standard library.
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { brotliCompressSync } from "node:zlib";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";

process.chdir(fileURLToPath(new URL(".", import.meta.url)));
const read = (file) => readFileSync(file, "utf8").replaceAll("\r\n", "\n");
const files = [
  "src/server.cjs",
  "src/index.html",
  "src/app.css",
  "src/app.js",
  "src/messages.json",
  "LICENSE",
];
const assets = Object.fromEntries(files.map((name) => [name, read(name)]));
const compose = read("compose.yaml");
const base = compose.split("      - ./src:")[0];
if (!base.endsWith("      - madar_data:/data\n"))
  throw Error("Review the Compose volume layout");
const volumes = "\nvolumes:\n  madar_data: {}\n";
const entry = '    entrypoint: ["/usr/local/bin/node"]\n';
mkdirSync("standalone", { recursive: true });

// YAML literal blocks preserve source formatting. Escape Compose's dollar interpolation.
const keys = files.map((name) => name.replace(/[^a-zA-Z0-9]/g, "_"));
const mounts = files
  .map(
    (name, i) =>
      "      - source: " + keys[i] + "\n        target: /opt/madar/" + name,
  )
  .join("\n");
const contents = files
  .map((name, i) => {
    const content = assets[name]
      .trimEnd()
      .split("\n")
      .map((line) => (line ? "      " + line.replace(/\$(?=[_$a-zA-Z{])/g, () => "$$") : ""))
      .join("\n");
    return "  " + keys[i] + ":\n    content: |2\n" + content;
  })
  .join("\n");
const standalone =
  base +
  entry +
  '    command: ["/opt/madar/src/server.cjs"]\n    configs:\n' +
  mounts +
  "\n" +
  volumes +
  "\nconfigs:\n" +
  contents +
  "\n";
writeFileSync("standalone/compose.yaml", standalone);

// Container Station rejects multiline commands on some versions. Keep that serialization
// out of the editable source. Materialize only the fixed file list on a memory filesystem.
const archive = brotliCompressSync(Buffer.from(JSON.stringify(assets)));
const digest = createHash("sha256").update(archive).digest("hex");
function unpack(expected, paths) {
  const fs = require("node:fs");
  const data = Buffer.from(process.argv[1], "base64");
  if (
    require("node:crypto").createHash("sha256").update(data).digest("hex") !==
    expected
  )
    throw Error("Incomplete bundle");
  const assets = JSON.parse(
    require("node:zlib").brotliDecompressSync(data).toString("utf8"),
  );
  const root = "/opt/madar/";
  fs.mkdirSync(root + "src", { recursive: true, mode: 0o755 });
  for (const path of paths)
    fs.writeFileSync(root + path, assets[path], { mode: 0o644 });
  require(root + "src/server.cjs");
}
const bootstrap =
  "(" +
  unpack.toString().replace(/\s*\n\s*/g, " ") +
  ")(" +
  JSON.stringify(digest) +
  "," +
  JSON.stringify(files) +
  ");";
const args = ["-e", bootstrap, "--", archive.toString("base64")];
if (Buffer.byteLength(args[3]) >= 128 * 1024)
  throw Error("Container argument is too large");
const qnap = base
  .replace(/\$\{MADAR_BIND:-127\.0\.0\.1\}:\$\{MADAR_PORT:-18080\}/, "18080")
  .replace(/\$\{(?:MADAR_ORIGIN|NPM_URL):-\}/g, "");
writeFileSync(
  "standalone/qnap.yaml",
  "# LAN port 18080. Set a password immediately on a trusted network.\n" +
    qnap +
    '    tmpfs:\n      - "/opt/madar:rw,noexec,nosuid,nodev,size=4m,mode=0755"\n' +
    entry +
    "    command: " +
    JSON.stringify(args) +
    "\n" +
    volumes,
);
