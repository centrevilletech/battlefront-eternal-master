import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash, createPublicKey, sign, verify } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { spawnSync } from "node:child_process";
import { identity, keyId, signedHeaders } from "../src/auth.js";
import { createMaster } from "../src/server.js";
import { DAY, setRole } from "../src/moderation/store.js";
import { validate } from "../src/moderation/evidence.js";

const id = (pair) => keyId(pair.publicKey);
const sha = (str) => createHash("sha256").update(str).digest("hex");
const notice = { "x-bfe-notice": "2026-10-11" };
const rules = { verifiedOnly: false, minimumAccountDays: 0, minimumStandingDays: 0, honorGlobalBans: true };
const signedClip = (server, row) => {
  const payload = JSON.stringify(row);
  return { payload, signature: sign(null, Buffer.from("BFE/review/1\n" + payload), server.privateKey).toString("base64") };
};

async function fixture(t, database, signing = identity()) {
  let now = Date.now();
  const app = createMaster({ now: () => now, database, signingKey: signing.privateKey });
  await new Promise((r) => app.server.listen(0, "127.0.0.1", r));
  const base = "http://127.0.0.1:" + app.server.address().port;
  if (t) t.after(() => app.close());
  const grant = (who, network = "blue", role = "moderator", enable = true) =>
    setRole(app.db, now, id(who), role, network, enable);
  const get = async (url) => (await fetch(base + url, { headers: notice })).json();
  async function post(name, who, value, code = 200, headers) {
    const path = "/v1/moderation/" + name, body = JSON.stringify(value);
    const response = await fetch(base + path, { method: "POST", body,
      headers: { ...notice, ...signedHeaders(who, "POST", path, body, now), ...headers } });
    const answer = await response.json();
    assert.equal(response.status, code, name + " " + (value.action ?? "") + " " + JSON.stringify(answer));
    return answer;
  }
  const review = (who, network, data, code) => post("review", who, { network, ...data }, code);
  const queue = async (who, network, view) => (await review(who, network, { action: "queue", view, page: 0 })).rows;
  const account = (who, data = { action: "status" }, code) => post("account", who, data, code);
  const feed = async (who, network, policy = rules) => verifyFeed(await post("feed", who, { network, rules: policy }));
  function verifyFeed({ publicKey, payload, signature }) {
    assert.equal(publicKey, signing.publicKey);
    assert(verify(null, Buffer.from(JSON.stringify(payload)),
      createPublicKey({ key: Buffer.from(publicKey, "base64"), type: "spki", format: "der" }), Buffer.from(signature, "base64")));
    assert.equal(payload.expires, now + 300000);
    return payload;
  }
  const official = async () => verifyFeed(await get("/v1/bans"));
  const clip = (server, player) => ({
    v: 1, server: id(server), target: id(player), network: "blue", map: "nab2", game: "swbf1",
    tick: 130, created: Math.floor(now / 1000), token: sha("one"), before: [], after: [], reason: "vision",
    track: [[120, 2, -5, 41, 230, 0], [132, 6, -5, 64, -1000, 1]],
  });
  return { app, base, grant, get, post, review, queue, account, feed, official, clip, now: () => now, step: (ms) => now += ms };
}
const ban = (player, report = null) => ({
  action: "ban", hours: 24, category: "vision", target: id(player), id: report, note: "reviewed match",
});

test("host grants separate moderator and enrolled server roles, with immediate revocation", async (t) => {
  const f = await fixture(t), server = identity(), mod = identity(), player = identity();
  const access = () => f.post("review", mod, { action: "access" });
  assert.deepEqual((await access()).scopes, []);
  await f.review(mod, "blue", ban(player), 403);
  f.grant(server, "blue", "server");
  f.grant(mod);
  assert.throws(() => f.grant(server));
  assert.throws(() => f.grant(server, "red", "server"));
  await f.review(server, "blue", ban(player), 403);
  await f.review(mod, "official", ban(player), 403);
  await f.review(mod, "blue", ban(mod), 403);
  await f.review(mod, "blue", { action: "queue", view: "accounts", page: 0 }, 403);
  assert.deepEqual((await access()).scopes, ["blue"]);
  f.grant(mod, "blue", "moderator", false);
  await f.review(mod, "blue", ban(player), 403);
  assert.deepEqual((await access()).scopes, []);
  assert.equal((await f.feed(server, "blue")).member, true);
  f.grant(server, "blue", "server", false);
  assert.equal((await f.feed(server, "blue")).member, false);
});

test("two enrolled servers share a scoped ban, other networks stay independent, signed official bans remain public", async (t) => {
  const f = await fixture(t), a = identity(), b = identity(), c = identity(), mod = identity(), admin = identity(), player = identity();
  f.grant(a, "blue", "server"); f.grant(b, "blue", "server"); f.grant(c, "red", "server");
  f.grant(mod); f.grant(admin, "official");
  const result = await f.review(mod, "blue", ban(player));
  await f.review(mod, "blue", ban(player), 409);
  const first = await f.feed(a, "blue");
  assert.deepEqual(first.bans, [{ player: id(player), reason: "vision", expires: result.expires }]);
  assert.deepEqual((await f.feed(b, "blue")).bans, first.bans);
  assert.equal(first.server, id(a));
  assert.deepEqual((await f.feed(c, "blue")).bans, []);
  assert.deepEqual((await f.feed(c, "red")).bans, []);
  assert.deepEqual((await f.official()).bans, []);
  await f.review(admin, "official", ban(player));
  assert.deepEqual((await f.official()).bans, first.bans);
  const unban = { action: "unban", id: result.id, note: "Corrected" };
  await f.review(admin, "official", unban, 404);
  await f.review(mod, "blue", unban);
  assert.deepEqual((await f.feed(b, "blue")).bans, []);
  assert.equal((await f.official()).bans.length, 1);
  f.step(DAY);
  assert.equal((await f.official()).bans.length, 0);
});

test("clips require a registered server and a second signature, survive retries and stay within the authorized queues", async (t) => {
  const f = await fixture(t), s = identity(), mod = identity(), admin = identity(), player = identity();
  const clip = f.clip(s, player), send = (body, code) => f.post("reports", s, body, code);
  const envelope = signedClip(s, clip);
  await send(envelope, 403);
  f.grant(s, "blue", "server"); f.grant(mod); f.grant(admin, "official");
  await send({ ...envelope, payload: envelope.payload + " " }, 403);
  await send(signedClip(s, { ...clip, network: "red" }), 403);
  await send(signedClip(s, { ...clip, server: id(mod) }), 403);
  await send(signedClip(s, { ...clip, reporter: id(mod) }), 400);
  await send(signedClip(s, { ...clip, track: [[130, 1, 1, 1, 0, 1], [130, 1, 1, 1, 0, 1]] }), 400);
  const result = await send(envelope);
  assert.deepEqual(await send(envelope), result);
  await send(signedClip(s, { ...clip, reason: "aim" }), 409);
  const detail = { action: "detail", id: result.id };
  assert.equal((await f.review(mod, "blue", detail)).payload, envelope.payload);
  await f.review(admin, "official", detail, 404);
  assert.equal((await f.queue(admin, "official", "reports")).length, 0);
  assert.equal((await f.queue(mod, "blue", "reports")).length, 1);
  assert.equal((await f.account(player)).bans.length, 0);
  const escalate = { action: "escalate", id: result.id, note: "Review internationally" };
  await f.review(mod, "blue", escalate);
  await f.review(mod, "blue", escalate, 409);
  assert.equal((await f.queue(admin, "official", "reports")).length, 1);
  await f.review(admin, "official", ban(mod, result.id), 409);
  await f.review(admin, "official", { action: "resolve", verdict: "inconclusive", note: "Short clip", id: result.id });
  assert.equal((await f.queue(mod, "blue", "reports")).length, 1);
  await f.review(mod, "blue", ban(player, result.id));
  assert.equal((await f.queue(mod, "blue", "history"))[0].outcome, "sanctioned");
  assert.equal((await f.queue(admin, "official", "history"))[0].outcome, "inconclusive");
  assert.deepEqual((await f.official()).bans, []);
  f.step(31 * DAY);
  f.app.sweep();
  await f.review(mod, "blue", detail, 404);
  assert((await f.queue(mod, "blue", "audit")).every((row) => !row.note));
});

test("verification requires a moderator, both linked profiles must agree, reputation is scoped and reversible", async (t) => {
  const f = await fixture(t), p = identity(), q = identity(), mod = identity(), admin = identity(), s = identity();
  f.grant(s, "blue", "server"); f.grant(admin, "official"); f.grant(mod);
  const policy = { ...rules, verifiedOnly: true, minimumAccountDays: 2, minimumStandingDays: 1 };
  const eligible = async () => (await f.feed(s, "blue", policy)).eligible.sort();
  const key = (who) => sha("BFE/eligible/1\n" + id(s) + "\n" + id(who));
  const apply = { action: "apply", agreement: "profile-1" };
  await f.account(p, { ...apply, agreement: "old" }, 428);
  assert.equal((await f.account(p, apply)).account.status, "pending");
  await f.account(p, apply, 409);
  await f.account(s, apply, 429);
  f.step(60000);
  await f.account(s, apply, 403);
  const [a] = await f.queue(admin, "official", "accounts");
  const verify = { action: "verify", account: a.id, expected: a.changed, status: "verified", note: "Known member" };
  await f.review(mod, "blue", verify, 403);
  assert.deepEqual(await eligible(), []);
  f.step(DAY);
  await f.review(admin, "official", verify);
  await f.review(admin, "official", verify, 409);
  assert.deepEqual(await eligible(), []);
  f.step(DAY);
  assert.deepEqual(await eligible(), [key(p)]);
  const link = { action: "link", owner: id(p), agreement: "profile-1" };
  await f.account(q, link, 403);
  await f.account(p, { action: "offer", player: id(q) });
  await f.account(identity(), link, 403);
  f.step(600000);
  await f.account(q, link, 403);
  await f.account(p, { action: "offer", player: id(q) });
  assert.equal((await f.account(q, link)).account.profiles.length, 2);
  assert.deepEqual(await eligible(), [key(p), key(q)].sort());
  const sanction = await f.review(mod, "blue", ban(p));
  assert.deepEqual((await f.feed(s, "blue")).bans.map((b) => b.player).sort(), [id(p), id(q)].sort());
  assert.equal((await f.account(q)).bans[0].id, sanction.id);
  assert.equal((await f.account(q)).account.officialStandingDays, 1);
  assert.deepEqual(await eligible(), []);
  f.step(DAY);
  assert.deepEqual(await eligible(), []);
  await f.review(mod, "blue", { action: "unban", id: sanction.id, note: "Decision corrected" });
  assert.deepEqual(await eligible(), [key(p), key(q)].sort());
  await f.review(admin, "official", ban(q));
  assert.deepEqual(await eligible(), []);
  assert.equal((await f.feed(s, "blue", { ...policy, honorGlobalBans: false })).eligible.length, 2);
  assert.equal((await f.official()).bans.length, 2);
  const [updated] = await f.queue(admin, "official", "accounts");
  await f.review(admin, "official", { ...verify, status: "suspended", expected: updated.changed });
  assert.equal((await f.account(p)).account.status, "suspended");
});

test("a profile without an account can appeal once, only to moderators of the issuing scope", async (t) => {
  const f = await fixture(t), p = identity(), mod = identity(), admin = identity();
  f.grant(mod); f.grant(admin, "official");
  const { id: sanction } = await f.review(mod, "blue", ban(p));
  const appeal = { action: "appeal", sanction, message: "Please check match timing" };
  await f.account(identity(), appeal, 404);
  await f.account(p, appeal);
  await f.account(p, appeal, 409);
  assert.deepEqual(await f.queue(admin, "official", "appeals"), []);
  const [row] = await f.queue(mod, "blue", "appeals");
  const response = { action: "appeal", id: row.id, decision: "accepted", reply: "Corrected" };
  await f.review(admin, "official", response, 404);
  await f.review(mod, "blue", response);
  await f.review(mod, "blue", response, 404);
  const status = await f.account(p);
  assert.equal(status.account, null);
  assert.deepEqual(status.bans, []);
  assert.equal(status.appeals[0].reply, response.reply);
  f.step(31 * DAY);
  f.app.sweep();
  assert.deepEqual((await f.account(p)).appeals, []);
});

test("upgrade from the original CLI preserves active bans and keeps notes private across process restarts", async (t) => {
  const home = mkdtempSync(join(tmpdir(), "bfe-upgrade-"));
  t.after(() => rmSync(home, { recursive: true }));
  const database = join(home, "master.sqlite");
  const signing = identity(), mod = identity(), p = identity();
  const cli = (...args) => {
    const r = spawnSync(process.execPath, ["src/admin.js", ...args], { env: { ...process.env, DATA_DIR: home } });
    assert.equal(r.status, 0, r.stderr.toString());
  };
  const db = new DatabaseSync(database);
  db.exec("CREATE TABLE bans(player TEXT PRIMARY KEY,reason TEXT NOT NULL,expires INTEGER NOT NULL)");
  const legacyUntil = Date.now() + DAY + 0.25;
  db.prepare("INSERT INTO bans VALUES(?,?,?)").run(id(p), "private text", legacyUntil);
  db.close();
  cli("grant", "official", id(mod));
  const f = await fixture(null, database, signing);
  const action = { action: "apply", agreement: "profile-1" }, another = identity();
  const headers = signedHeaders(another, "POST", "/v1/moderation/account", JSON.stringify(action));
  try {
    const before = await f.official();
    assert.equal(before.bans[0].player, id(p));
    assert.equal(before.bans[0].reason, "other");
    assert.equal(before.bans[0].expires, Math.ceil(legacyUntil));
    await f.post("account", another, action, 200, headers);
    assert.equal((await f.queue(mod, "official", "bans")).length, 1);
  } finally { await f.app.close(); }
  const g = await fixture(t, database, signing);
  assert.equal((await g.post("account", another, action, 409, headers)).error, "request already used");
  assert.equal((await g.queue(mod, "official", "bans")).length, 1);
  cli("unban", id(p));
  assert.deepEqual((await g.official()).bans, []);
  cli("ban", id(p), "1", "private text");
  assert.equal((await g.official()).bans.length, 1);
  cli("revoke", "official", id(mod));
  await g.review(mod, "official", { action: "queue", view: "bans", page: 0 }, 403);
});

test("bounded evidence decoding rejects mutations, extra identifiers and invalid timeline points", async (t) => {
  const f = await fixture(t);
  const original = f.clip(identity(), identity());
  const point = Object.fromEntries(["accepted", "rejected", "presses", "late", "future", "outsideLife",
    "requestedP50Ticks", "requestedP99Ticks", "views", "limitedViews", "divergentAim", "droppedControls"].map((k) => [k, 1]));
  original.before = [{ ...point, tick: 120, enforcing: false, rewindTicks: 3.5, rttMs: null }];
  original.after = [{ ...point, tick: 180, enforcing: true, rewindTicks: 4, rttMs: 200 }];
  const check = (clip) => validate(JSON.stringify(clip), f.now());
  assert.deepEqual(check(original), original);
  for (const field of Object.keys(original)) {
    const changed = { ...original };
    delete changed[field];
    assert.throws(() => check(changed));
  }
  for (const change of [
    { before: [original.after[0]] }, { after: [original.before[0]] }, { after: Array(12).fill(original.after[0]) },
    { before: [{ ...original.before[0], name: "secret" }] }, { created: original.created + 3600 },
    { track: [[1, -1, -1, -1, 7200, 2]] }, { track: Array(211).fill(original.track[0]) },
    { map: "<example>" }, { reason: "full text" }, { tick: -1 }, { before: [{ ...original.before[0], rewindTicks: -1 }] },
  ]) assert.throws(() => check({ ...original, ...change }));
  // Reproducible field-level fuzz corpus. Values need to pass the exact
  // schema or cause a controlled client error, never a service exception.
  let seed = 0x6e7714;
  const next = () => seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
  const values = [null, "a", " ", 0, 1, -1, 0x100000000, [], [1], {}, false, true, 2.5, "1".repeat(1024)];
  for (let i = 0; i < 10000; i++) {
    const copy = structuredClone(original);
    const group = [copy, copy.before[0], copy.after[0], copy.track[0]][next() >>> 30];
    const keys = Object.keys(group);
    group[keys[next() % keys.length]] = values[next() % values.length];
    try { check(copy); } catch (e) { assert.equal(e.status, 400, e.message); }
  }
});

test("a directory listing never names a moderation network without the current enrollment", async (t) => {
  const f = await fixture(t), s = identity();
  const moderation = { network: "blue", verifiedOnly: true, minimumAccountDays: 2, minimumStandingDays: 3, shareReports: true };
  const entry = {
    name: "Fixture", version: "test", protocol: 1, profile: "test", simulation: "test",
    content: "test", rotation: ["swbf1/nab2:rep:conquest"], players: 0, maxPlayers: 32, relayPolicy: "always",
    endpoints: [], fingerprint: "sha-256 " + Array(32).fill("AB").join(":"), moderation,
  };
  const announce = async () => {
    const path = "/v1/servers", body = JSON.stringify(entry);
    const r = await fetch(f.base + path, { method: "POST", body,
      headers: { ...notice, ...signedHeaders(s, "POST", path, body) } });
    const value = await r.json();
    assert.equal(r.status, 201, JSON.stringify(value));
    return value;
  };
  assert.equal((await announce()).moderation, undefined);
  f.grant(s,"blue","server");
  assert.deepEqual((await announce()).moderation, moderation);
  const get = () => f.get("/v1/servers/" + id(s));
  assert.deepEqual((await get()).moderation, moderation);
  f.grant(s,"blue","server",false);
  assert.equal((await get()).moderation, undefined);
  f.grant(s,"red","server");
  assert.equal((await announce()).moderation, undefined);
});

test("review UI only serves fixed public assets with a self-hosted content policy", async (t) => {
  const f = await fixture(t);
  for (const path of ["/moderation","/moderation/","/moderation/style.css","/moderation/app.js","/moderation/clip.js"]) {
    const r = await fetch(f.base + path);
    assert.equal(r.status, 200);
    assert.match(r.headers.get("content-security-policy"), /frame-ancestors 'none'/);
    assert.doesNotMatch(r.headers.get("content-security-policy"), /unsafe/);
    assert.equal(r.headers.get("cache-control"), "no-store");
    assert.equal(r.headers.get("access-control-allow-origin"), null);
    assert.equal(r.headers.get("x-content-type-options"), "nosniff");
    assert.doesNotMatch(await r.text(), /innerHTML|eval\(|PRIVATE KEY/);
  }
  for (const path of ["/moderation/unknown", "/moderation/store.js", "/moderation/master.sqlite"]) {
    assert.equal((await fetch(f.base + path)).status, 404);
  }
});

test("moderation requests require signed consent and do not expose cross-origin responses", async (t) => {
  const f = await fixture(t), user = identity(), path = "/v1/moderation/account";
  const body = JSON.stringify({ action: "status" });
  const origin = { origin: "https://other.invalid", "content-type": "application/json" };
  for (const [headers, method, status] of [
    [origin, "OPTIONS", 204],
    [origin, "POST", 428],
    [{ ...origin, ...notice }, "POST", 401],
    [{ ...origin, ...notice, ...signedHeaders(user, "POST", path, body) }, "POST", 200],
  ]) {
    const response = await fetch(f.base + path, { method, headers, body: method === "POST" ? body : undefined });
    assert.equal(response.status, status);
    assert.equal(response.headers.get("access-control-allow-origin"), null);
  }
});

test("a decision cannot silently overflow an enrolled server's complete snapshot", async (t) => {
  const f = await fixture(t), mod = identity(), server = identity(), player = identity();
  f.grant(mod); f.grant(server, "blue", "server");
  f.app.db.exec("BEGIN");
  try {
    const add = f.app.db.prepare("INSERT INTO sanctions(id,scope,target,category,issued,expires,actor) VALUES(?,'blue',?,'vision',?,?,'host')");
    for (let i = 0; i < 2700; i++) add.run(i.toString(16).padStart(32, "0"), sha("test" + i), f.now(), f.now() + DAY);
    const account = f.app.db.prepare("INSERT INTO accounts VALUES(?,?,'verified',?,?)");
    const link = f.app.db.prepare("INSERT INTO profiles VALUES(?,?,?)");
    for (let i = 0; i < 10000; i++) {
      const id = i.toString(16).padStart(32, "0");
      account.run(id, f.now(), f.now(), f.now());
      link.run(sha("player" + i), id, f.now());
    }
  } finally { f.app.db.exec("COMMIT"); }
  await f.review(mod, "blue", ban(player), 503);
  assert.deepEqual((await f.account(player)).bans, []);
  const feed = await f.feed(server, "blue", { ...rules, verifiedOnly: true });
  assert.equal(feed.bans.length, 2700);
  assert.equal(feed.eligible.length, 10000);
  assert(Buffer.byteLength(JSON.stringify(feed)) < 1024 * 1024 - 512);
});

test("verification and evidence are isolated from unsolicited identity claims and replayed decisions", async (t) => {
  const f = await fixture(t), user = identity(), mod = identity(), player = identity();
  f.grant(mod, "official");
  await f.post("review", user, { action: "access", actor: id(mod) }, 400);
  await f.review(user, "official", { ...ban(player), actor: id(mod) }, 403);
  await f.account(user, { action: "status", player: id(mod) }, 400);
  await f.post("feed", user, { network: "official", rules: { ...rules, minimumStandingDays: 7 } }, 400);
  await f.post("feed", user, { network: "blue", rules: { ...rules, verifiedOnly: true, minimumAccountDays: 3651 } }, 400);
  await f.post("review", mod, { ...ban(player), network: "official", hours: 0 }, 400);
  await f.post("review", mod, { ...ban(player), network: "official", note: "x\u202ey" }, 400);
  const path = "/v1/moderation/review", data = { ...ban(player), network: "official" };
  const headers = signedHeaders(mod, "POST", path, JSON.stringify(data));
  const decision = await f.post("review", mod, data, 200, headers);
  await f.post("review", mod, data, 401, headers);
  assert.equal((await f.account(player)).bans[0].id, decision.id);
  assert.equal((await f.queue(mod, "official", "audit")).filter((row) => row.action === "ban").length, 1);
});
