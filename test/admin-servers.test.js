import { test } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtempSync, rmSync, statSync } from "node:fs";
import { connect } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { identity, signedHeaders } from "../src/auth.js";
import { createMaster } from "../src/server.js";

const entry = {
  name: "Host view",
  protocol: 1,
  simulation: "test",
  content: "test",
  rotation: ["swbf1/nab2:rep:conquest"],
  players: 3,
  maxPlayers: 8,
  relayPolicy: "auto",
  endpoints: [],
  fingerprint: "sha-256 " + Array(32).fill("AB").join(":"),
};
const read = (path) =>
  new Promise((done, failed) => {
    let text = "";
    connect(path)
      .setEncoding("utf8")
      .on("data", (part) => (text += part))
      .on("end", () => done(JSON.parse(text)))
      .on("error", failed);
  });

test("the host-only socket lists each server with the address it registers from", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "bfe-master-admin-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const socket = join(dir, "admin.sock");
  const app = createMaster({ signingKey: identity().privateKey, adminSocket: socket });
  await new Promise((r) => app.server.listen(0, "127.0.0.1", r));
  t.after(() => app.close());
  const keys = identity(),
    body = JSON.stringify(entry),
    url = `http://127.0.0.1:${app.server.address().port}/v1/servers`;
  const register = () =>
    fetch(url, {
      method: "POST",
      body,
      headers: { "x-bfe-notice": "2026-10-11", ...signedHeaders(keys, "POST", "/v1/servers", body, Date.now()) },
    });
  const r = await register();
  assert.equal(r.status, 201);
  const listed = await r.json();
  // The public list never carries the address of a server that offers no endpoint.
  assert.equal(JSON.stringify(listed).includes("127.0.0.1"), false);
  assert.equal(statSync(socket).mode & 0o777, 0o600);

  let view = await read(socket);
  assert.equal(view.servers.length, 1);
  const [s] = view.servers;
  assert.equal(s.id, listed.id);
  assert.equal(s.name, "Host view");
  assert.deepEqual(s.addresses, { ipv4: "127.0.0.1" });
  assert.equal(s.players, 3);
  assert.equal(s.maxPlayers, 8);
  assert.equal(s.relayPolicy, "auto");
  assert.deepEqual(s.endpoints, []);
  assert.equal(s.signaling, false);
  assert.ok(Date.parse(s.listedSince) <= Date.parse(s.lastHeartbeat));

  // A heartbeat keeps the time the server was first listed.
  assert.equal((await register()).status, 201);
  view = await read(socket);
  assert.equal(view.servers[0].listedSince, s.listedSince);

  // The host command reads the same socket.
  const admin = fileURLToPath(new URL("../src/admin.js", import.meta.url));
  const { stdout } = await promisify(execFile)(process.execPath, [admin, "servers"], {
    env: { ...process.env, DATA_DIR: dir, ADMIN_SOCKET: socket },
  });
  assert.equal(JSON.parse(stdout).servers[0].addresses.ipv4, "127.0.0.1");
});

test("a master whose admin socket cannot open keeps listing servers", async (t) => {
  const app = createMaster({
    signingKey: identity().privateKey,
    adminSocket: join(tmpdir(), "bfe-master-missing-folder", "nested", "admin.sock"),
  });
  await new Promise((r) => app.server.listen(0, "127.0.0.1", r));
  t.after(() => app.close());
  const r = await fetch(`http://127.0.0.1:${app.server.address().port}/v1/servers`, {
    headers: { "x-bfe-notice": "2026-10-11" },
  });
  assert.equal(r.status, 200);
});
