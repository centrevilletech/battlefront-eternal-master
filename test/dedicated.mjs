// Cross-repository test fixture. Never opens an external port, writes a
// database, or adds grants to the host's directory. Child gets only its URL.
import { createPrivateKey, createPublicKey } from "node:crypto";
import { spawn } from "node:child_process";
import { once } from "node:events";
import assert from "node:assert/strict";
import { identity, keyId } from "../src/auth.js";
import { createMaster } from "../src/server.js";
import { setRole } from "../src/moderation/store.js";

const [command, ...args] = process.argv.slice(2);
if (!command) throw Error("Run with the matching Rust test command. See MODERATION.md.");
function principal(seed) {
  const key = createPrivateKey({
    key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.alloc(32, seed)]),
    format: "der", type: "pkcs8",
  });
  return keyId(createPublicKey(key).export({ type: "spki", format: "der" }).toString("base64"));
}
const app = createMaster({ signingKey: identity().privateKey, turnSecret: "fixture-only" });
try {
  for (const seed of [164, 165]) setRole(app.db, Date.now(), principal(seed), "server", "blue", true);
  for (const scope of ["blue", "official"]) setRole(app.db, Date.now(), principal(166), "moderator", scope, true);
  await new Promise((r) => app.server.listen(0, "127.0.0.1", r));
  const url = "http://127.0.0.1:" + app.server.address().port;
  const child = spawn(command, args, { stdio: "inherit", env: { ...process.env, BFE_TEST_MASTER: url } });
  const [status] = await once(child, "exit");
  assert.equal(status, 0, "dedicated test command failed");
  assert.equal(app.db.prepare("SELECT COUNT(*) AS n FROM evidence").get().n, 1);
  assert.equal(app.db.prepare("SELECT COUNT(*) AS n FROM appeals WHERE decision='accepted'").get().n, 1);
  assert.equal(app.db.prepare("SELECT COUNT(*) AS n FROM sanctions WHERE revoked IS NULL").get().n, 0);
  assert.equal(app.db.prepare("SELECT COUNT(*) AS n FROM accounts WHERE status='verified'").get().n, 1);
  console.log("Cross-service moderation passed.");
} finally {
  await app.close();
}
