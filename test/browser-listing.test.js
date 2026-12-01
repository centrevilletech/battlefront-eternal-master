import { test } from "node:test";
import assert from "node:assert/strict";
import { identity, signedHeaders } from "../src/auth.js";
import { battleQuery, createMaster } from "../src/server.js";

const entry = {
  name: "Planet Lightwave - Pro Duals", protocol: 3, simulation: "bfe-sim-25", content: "c",
  rotation: ["swbf1/bes2:rep:conquest", "swbf1/bes2:imp:conquest"], players: 2, maxPlayers: 64,
  relayPolicy: "never", fingerprint: "sha-256 " + Array(32).fill("AB").join(":"),
  endpoints: [{ port: 18452, transport: "udp" }],
  description: "Cloud City only. No bots; teams assigned.",
  sponsor: { name: "Alabama Lightwave", url: "https://alabamalightwave.com/", logo: "https://alabamalightwave.com/images/al-logo-white.png" },
  location: "Alabama, US",
  query: "?map=bes2&side=rep&ai=off&seed=1&match=" + "a".repeat(32),
  battle: { map: "bes2", mapName: "BESPIN: CLOUD CITY", side: "rep", era: "cw", mode: "conquest" },
  bots: false, autoAssignTeams: true, friendlyFire: false, spawnProtection: 5, spawnWave: 5, uptime: 3600,
};

// A master behind a trusted proxy, so each request can come from the
// address its x-real-ip names (a server's IPv4 and IPv6 heartbeats).
async function fixture(t) {
  let now = Date.now();
  const app = createMaster({ now: () => now, trustedProxies: ["127.0.0.1"], signingKey: identity().privateKey });
  await new Promise((r) => app.server.listen(0, "127.0.0.1", r));
  t.after(() => app.close());
  const base = `http://127.0.0.1:${app.server.address().port}`, keys = identity();
  const request = (path, method, value, from) => {
    const body = value === undefined ? "" : JSON.stringify(value);
    return fetch(base + path, { method, headers: { "x-bfe-notice": "2026-10-11", "x-real-ip": from, ...signedHeaders(keys, method, path, body, now) }, body: body || undefined });
  };
  return { request, advance: (ms) => (now += ms) };
}

test("the listing carries what the server browser shows, and leaves out what does not check out", async (t) => {
  const f = await fixture(t);
  const r = await f.request("/v1/servers", "POST", entry, "8.8.8.8");
  assert.equal(r.status, 201);
  const s = await r.json();
  for (const key of ["description", "location", "query", "battle", "bots", "autoAssignTeams", "friendlyFire", "spawnProtection", "spawnWave", "uptime"]) assert.deepEqual(s[key], entry[key], key);
  // The sponsor's name and site as sent; its logo address never (a sponsored server's logo is served by the directory).
  assert.deepEqual(s.sponsor, { ...entry.sponsor, logo: null });
  const odd = await (await f.request("/v1/servers/" + s.id, "PUT", { ...entry, description: "bad\u0007", sponsor: { name: "S", url: "http://insecure.example/", logo: "javascript:alert(1)" },
    query: "?map=bes2&side=rep&ai=expert", battle: { map: "../etc" }, bots: "yes", uptime: -1, friendlyFire: "no", spawnProtection: 11, spawnWave: 5.5 }, "8.8.8.8")).json();
  assert.deepEqual([odd.friendlyFire, odd.spawnProtection, odd.spawnWave], [undefined, undefined, undefined], "unusable rules are left out");
  assert.deepEqual([odd.description, odd.sponsor, odd.query, odd.battle, odd.bots, odd.uptime], [null, { name: "S", url: null, logo: null }, null, null, null, null], "dropped, never refused");
  assert.equal(odd.name, entry.name, "the server stays listed");
});

// Battle queries exactly as bfeserver lists them, printed by its own listing code
// (rust/bfe-server local_server.rs, test listed_query_capture, run 1 Dec 2026):
// the rotation entry's query, the operator's rules, the match token, the /info query.
// Every key in them is known here, spawn protection (sp) and spawn wave (wave) included.
const LISTED = {
  "2004-default": "?map=nab2&side=rep&ai=classic&seed=1&match=76782c22deae89cf4234cec78169e1a5",
  "2004-all-rules": "?map=bes2&side=imp&ai=classic&seed=1&ff=0&padAimAssist=1&sp=5&tier=hard&bots=8&match=739c15ee3fbf0f088454295ff627baad",
  "2005-con-all-rules": "?map=swbf2/tat2&side=all&ai=enhanced&seed=1&mode=con&ff=0&padAimAssist=1&wave=5&sp=10&tier=easy&bots=20&time=15&reinf=150&heroes=1&heroUnlock=1&heroPoints=12&heroSeconds=45&heroAssign=2&heroReturn=90&match=afc60702eb459415223b80c4795c4bc5",
  "2005-ass": "?map=swbf2/spa6&side=rep&ai=classic&seed=1&mode=ass&bots=16&limit=250&heroes=0&match=784f346c741ded9c0b794c84b36431d1",
  "2005-hunt": "?map=swbf2/geo1&side=rep&ai=off&seed=1&mode=hunt&wave=0&time=5&limit=40&match=d7241110b4a47311f38ca021442b1124",
  "2005-eli-default": "?map=swbf2/tat2&side=all&ai=classic&seed=1&mode=eli&match=147ae76bc906d50263da3f1ec3ab0781",
};

test("a battle query as bfeserver lists it is kept for both games, an unknown key left out on its own", () => {
  assert.equal(battleQuery(LISTED["2004-default"]), LISTED["2004-default"]);
  assert.equal(battleQuery(LISTED["2004-all-rules"]), LISTED["2004-all-rules"]);
  assert.equal(battleQuery(LISTED["2005-con-all-rules"]), LISTED["2005-con-all-rules"]);
  assert.equal(battleQuery(LISTED["2005-ass"]), LISTED["2005-ass"]);
  assert.equal(battleQuery(LISTED["2005-hunt"]), LISTED["2005-hunt"]);
  assert.equal(battleQuery(LISTED["2005-eli-default"]), LISTED["2005-eli-default"]);
  // Kept as written: the map's slash is not re-encoded.
  assert.match(battleQuery(LISTED["2005-ass"]), /map=swbf2\/spa6&/);
  // Mode tokens follow bfe-family's rule: 1 to 32 of a-z, 0-9 and underscore.
  assert.equal(battleQuery("?map=swbf2/tat2&side=all&mode=1flag_alt"), "?map=swbf2/tat2&side=all&mode=1flag_alt");
  // A future key, repeated or not, never costs the query.
  assert.equal(battleQuery("?map=bes2&future=1&future=2&side=rep"), "?map=bes2&side=rep");
});

test("a battle query still refuses a bad map, a bad value on a known key, a repeated known key, and anything too long", () => {
  const real = LISTED["2005-ass"], base = "?map=swbf2/spa6&side=rep";
  for (const bad of [
    "?side=rep", "map=bes2", "?map=<x>", "?map=swbf3/tat2", "?map=swbf2/", "?map=a/b/c", "?map=", // the map
    "?map=bes2&ai=expert", "?map=bes2&map=nab2", real + "&mode=con", // a bad or repeated known key
    base + "&bots=65", base + "&tier=insane", base + "&heroAssign=3", base + "&heroes=2", base + "&limit=0",
    base + "&time=601", base + "&reinf=1001", base + "&heroSeconds=3601", base + "&ff=2", base + "&seed=12345678901",
    base + "&match=" + "g".repeat(32), base + "&bots=1e2", base + "&bots=-1", base + "&mode=con!",
    base + "&mode=" + "a".repeat(33), base + "&mode=CON",
    base + "&sp=11", base + "&wave=31", base + "&wave=1.5",
    "?map=bes2&" + "k".repeat(33) + "=1", "?map=bes2&x=" + "v".repeat(97), // a key or a value too long
    "?map=bes2" + "&x=1".repeat(48), // too many pairs
    "?map=bes2&side=" + "r".repeat(509), // the whole query too long
  ]) assert.throws(() => battleQuery(bad), /invalid query/, bad);
});

test("a direct server is listed at the address of each family its heartbeats come from, while fresh", async (t) => {
  const f = await fixture(t);
  const s = await (await f.request("/v1/servers", "POST", entry, "8.8.8.8")).json();
  assert.deepEqual(s.endpoints, [{ address: "8.8.8.8", port: 18452, transport: "udp", verified: false }]);
  f.advance(20000);
  const both = await (await f.request("/v1/servers/" + s.id, "PUT", entry, "2001:4860:4860::8888")).json();
  assert.deepEqual(both.endpoints.map((e) => e.address).sort(), ["2001:4860:4860:0:0:0:0:8888", "8.8.8.8"].sort());
  // IPv4 stops (the host lost it): its address goes after 90 seconds.
  for (let i = 0; i < 5; i++) { f.advance(20000); await f.request("/v1/servers/" + s.id, "PUT", entry, "2001:4860:4860::8888"); }
  const listed = (await (await f.request("/v1/servers", "GET", undefined, "8.8.4.4")).json()).servers[0];
  assert.deepEqual(listed.endpoints.map((e) => e.address), ["2001:4860:4860:0:0:0:0:8888"]);
  const relayed = await (await f.request("/v1/servers/" + s.id, "PUT", { ...entry, relayPolicy: "auto", endpoints: [] }, "8.8.8.8")).json();
  assert.deepEqual(relayed.endpoints, [], "a server that lists no endpoint has none");
  assert.equal((await f.request("/v1/servers/" + s.id, "PUT", { ...entry, endpoints: [{ address: "1.1.1.1", port: 18452, transport: "udp" }] }, "8.8.8.8")).status, 400, "another address still needs proof");
});

// What a Battlefront II server says, as the game server sends it.
const second = {
  ...entry, name: "Mos Eisley Nights", rotation: ["swbf2/tat2:gcw:hunt", "swbf1/nab2:rep:conquest"],
  query: "?map=swbf2/tat2&side=all&ai=enhanced&seed=1&mode=hunt",
  battle: { family: "swbf2", map: "swbf2/tat2", mapName: "Tatooine: Mos Eisley", side: "all", era: "gcw", mode: "hunt" },
  games: ["swbf1", "swbf2"], password: true,
};
async function listed(f, value, from = "8.8.8.8") {
  const r = await f.request("/v1/servers", "POST", value, from);
  assert.equal(r.status, 201);
  return r.json();
}
// A released client reads each of these as text: a null refuses the whole list.
const noNull = (value, where = "battle") => {
  for (const [key, v] of Object.entries(value)) assert.notEqual(v, null, `${where}.${key} is never null`);
};

test("a 2005 server's battle is listed with its game, its qualified map, its games and its lock", async (t) => {
  const f = await fixture(t);
  const s = await listed(f, second);
  assert.deepEqual(s.battle, second.battle);
  assert.deepEqual(s.games, ["swbf1", "swbf2"]);
  assert.equal(s.password, true);
  assert.equal(s.query, second.query, "a 2005 battle query is listed as the server wrote it");
  const only = await listed(await fixture(t), { ...second, games: ["swbf2"] });
  assert.deepEqual(only.games, ["swbf2"]);
});

test("a 2004 server's listing has none of the second game's keys", async (t) => {
  const f = await fixture(t);
  const s = await listed(f, entry);
  assert.deepEqual(s.battle, entry.battle);
  for (const key of ["password", "games"]) assert.equal(Object.hasOwn(s, key), false, key);
  assert.equal(Object.hasOwn(s.battle, "family"), false, "family");
  const fresh = await listed(await fixture(t), { ...entry, battle: { ...entry.battle, family: "swbf1" }, password: false, games: undefined });
  assert.equal(Object.hasOwn(fresh.battle, "family"), false, "a 2004 battle never names a family");
  assert.equal(Object.hasOwn(fresh, "password"), false);
});

test("the password is written only as true, whatever a server sends", async (t) => {
  for (const bad of [false, "true", "yes", 1, 0, null, {}, [true], "hunter2"]) {
    const s = await listed(await fixture(t), { ...entry, password: bad });
    assert.equal(Object.hasOwn(s, "password"), false, JSON.stringify(bad));
  }
  assert.equal((await listed(await fixture(t), { ...entry, password: true })).password, true);
});

test("the battle's family is exactly swbf2 or absent", async (t) => {
  for (const bad of ["swbf1", "SWBF2", "swbf3", "", null, true, 2, ["swbf2"], { swbf2: 1 }]) {
    const s = await listed(await fixture(t), { ...second, battle: { ...second.battle, family: bad } });
    assert.equal(Object.hasOwn(s.battle, "family"), false, JSON.stringify(bad));
    assert.equal(s.battle.map, "swbf2/tat2", "the battle stays listed");
  }
});

test("the games are one or two distinct known games, else left out", async (t) => {
  for (const good of [["swbf1"], ["swbf2"], ["swbf1", "swbf2"], ["swbf2", "swbf1"]]) {
    assert.deepEqual((await listed(await fixture(t), { ...entry, games: good })).games, good, JSON.stringify(good));
  }
  for (const bad of [[], ["swbf1", "swbf1"], ["swbf1", "swbf2", "swbf1"], ["swbf3"], ["swbf1", "swbf9"], ["SWBF1"], "swbf1", null, {}, [null], [1], 7]) {
    const s = await listed(await fixture(t), { ...entry, games: bad });
    assert.equal(Object.hasOwn(s, "games"), false, JSON.stringify(bad));
    assert.equal(s.name, entry.name, "the server stays listed");
  }
});

test("the battle's map takes the 2005 qualified id and nothing else with a slash", async (t) => {
  for (const good of ["tat2", "swbf2/tat2", "swbf2/kam1", "SWBF2/Tat2"]) {
    const s = await listed(await fixture(t), { ...second, battle: { map: good } });
    assert.deepEqual(s.battle, { map: good }, good);
  }
  for (const bad of ["swbf1/nab2", "swbf2/", "swbf2/a/b", "swbf2//tat2", "/tat2", "../etc", "swbf2/../x", "swbf2/" + "a".repeat(65), "a".repeat(65), "", null, 5]) {
    const s = await listed(await fixture(t), { ...second, battle: { map: bad, mapName: "T", mode: "hunt" } });
    assert.equal(s.battle, null, JSON.stringify(bad));
    assert.equal(s.name, second.name, "the server stays listed");
  }
});

test("a battle never carries a null: a member that is absent or invalid is left out", async (t) => {
  for (const [sent, kept] of [
    [{ map: "swbf2/tat2" }, { map: "swbf2/tat2" }],
    [{ map: "bes2", mapName: null, side: null, era: null, mode: null }, { map: "bes2" }],
    [{ map: "bes2", mapName: "bad\u0007", side: "../x", era: "ww1", mode: "a b" }, { map: "bes2" }],
    [{ map: "bes2", mapName: "x".repeat(61), side: "x".repeat(65), era: 3, mode: {} }, { map: "bes2" }],
    [{ map: "bes2", mapName: "", side: "", era: "", mode: "" }, { map: "bes2" }],
    [{ map: "bes2", mapName: "BESPIN: CLOUD CITY", era: "gcw" }, { map: "bes2", mapName: "BESPIN: CLOUD CITY", era: "gcw" }],
    [{ map: "swbf2/tat2", mode: "hunt", extra: "dropped", mapName: 7 }, { map: "swbf2/tat2", mode: "hunt" }],
  ]) {
    const s = await listed(await fixture(t), { ...entry, battle: sent });
    assert.deepEqual(s.battle, kept, JSON.stringify(sent));
    noNull(s.battle);
    assert.equal(s.name, entry.name, "the server stays listed");
  }
  for (const [sent, listedAs] of [[null, null], [undefined, null], ["bes2", null], [[], null], [{}, null]]) {
    const s = await listed(await fixture(t), { ...entry, battle: sent });
    assert.equal(s.battle, listedAs, JSON.stringify(sent));
  }
});

test("everything a released client reads as text is text or left out, for every kind of server", async (t) => {
  for (const value of [entry, second, { ...entry, battle: { map: "bes2" }, description: null, location: null }]) {
    const s = await listed(await fixture(t), value);
    if (s.battle) noNull(s.battle);
    if (s.password !== undefined) assert.equal(s.password, true);
    for (const e of s.endpoints) noNull(e, "endpoint");
    for (const m of s.rotation) assert.equal(typeof m, "string");
    for (const key of ["id", "name", "content", "simulation", "fingerprint", "relayPolicy"]) assert.equal(typeof s[key], "string", key);
  }
});
