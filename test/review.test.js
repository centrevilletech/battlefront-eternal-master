// Findings of the security review of sponsor logos and server names (3, 5, 6, 8a).
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { deflateSync, crc32 } from "node:zlib";
import { identity, signedHeaders, keyId } from "../src/auth.js";
import { createMaster } from "../src/server.js";
import { checkLogo } from "../src/png.js";

const sha = (b) => createHash("sha256").update(b).digest("hex");
const chunk = (type, data = Buffer.alloc(0)) => {
  const body = Buffer.concat([Buffer.from(type, "latin1"), data]);
  const out = Buffer.alloc(8 + data.length + 4);
  out.writeUInt32BE(data.length, 0);
  body.copy(out, 4);
  out.writeUInt32BE(crc32(body), 8 + data.length);
  return out;
};
// A PNG of the given colour type and depth; `before` chunks go between IHDR and IDAT, `after`
// between IDAT and IEND, `end` is IEND's payload.
function png({ width = 4, height = 4, colour = 6, depth = 8, before = [], after = [], end = Buffer.alloc(0) } = {}) {
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = depth;
  ihdr[9] = colour;
  const channels = { 0: 1, 2: 3, 3: 1, 4: 2, 6: 4 }[colour];
  const row = 1 + Math.ceil((width * channels * depth) / 8);
  const raw = Buffer.alloc(height * row, 0);
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk("IHDR", ihdr),
    ...before.map(([t, d]) => chunk(t, d)),
    chunk("IDAT", deflateSync(raw)),
    ...after.map(([t, d]) => chunk(t, d)),
    chunk("IEND", end),
  ]);
}
const text = (keyword, value) => Buffer.from(`${keyword}\0${value}`, "latin1");
const palette = (n) => Buffer.alloc(3 * n, 0x40);

test("6: the PNG check keeps to a whole, plain picture", () => {
  // The live sponsor's logo: cHRM bKGD pHYs tIME and three short tEXt before its data.
  const live = png({ colour: 4, before: [["cHRM", Buffer.alloc(32, 1)], ["bKGD", Buffer.alloc(2)], ["pHYs", Buffer.alloc(9)],
    ["tIME", Buffer.from([7, 234, 6, 24, 1, 57, 10])], ["tEXt", text("date:create", "2026-06-24T01:57:10+00:00")],
    ["tEXt", text("date:modify", "2026-06-24T01:57:10+00:00")], ["tEXt", text("date:timestamp", "2026-06-24T01:57:10+00:00")]] });
  assert.deepEqual(checkLogo(live), { width: 4, height: 4 }, "the live sponsor's chunk layout passes");
  assert.ok(checkLogo(png({ colour: 2, before: [["sRGB", Buffer.from([0])], ["gAMA", Buffer.alloc(4)], ["tRNS", Buffer.alloc(6)]] })));
  assert.ok(checkLogo(png({ colour: 3, depth: 2, before: [["PLTE", palette(4)], ["tRNS", Buffer.alloc(3)]] })));
  const refused = {
    "IEND with a payload": png({ end: Buffer.alloc(100, 7) }),
    "two PLTE": png({ colour: 3, before: [["PLTE", palette(4)], ["PLTE", palette(4)]] }),
    "PLTE on grey": png({ colour: 0, before: [["PLTE", palette(4)]] }),
    "PLTE on grey and alpha": png({ colour: 4, before: [["PLTE", palette(4)]] }),
    "PLTE longer than the depth allows": png({ colour: 3, depth: 1, before: [["PLTE", palette(3)]] }),
    "tRNS on RGBA": png({ colour: 6, before: [["tRNS", Buffer.alloc(6)]] }),
    "tRNS of the wrong length": png({ colour: 2, before: [["tRNS", Buffer.alloc(2)]] }),
    "tRNS longer than the palette": png({ colour: 3, before: [["PLTE", palette(2)], ["tRNS", Buffer.alloc(3)]] }),
    "tRNS before PLTE": png({ colour: 3, before: [["tRNS", Buffer.alloc(1)], ["PLTE", palette(2)]] }),
    "iCCP": png({ before: [["iCCP", Buffer.concat([text("icc", ""), Buffer.from([0]), deflateSync(Buffer.alloc(100000))])]] }),
    "zTXt": png({ before: [["zTXt", Buffer.concat([text("k", ""), Buffer.from([0]), deflateSync(Buffer.alloc(1000))])]] }),
    "iTXt": png({ before: [["iTXt", text("k", "x")]] }),
    "eXIf": png({ before: [["eXIf", Buffer.alloc(64)]] }),
    "an animation (acTL)": png({ before: [["acTL", Buffer.alloc(8)]] }),
    "a private chunk": png({ before: [["prVt", Buffer.alloc(16)]] }),
    "a big tEXt": png({ before: [["tEXt", text("Comment", "x".repeat(20000))]] }),
    "many tEXt": png({ before: Array.from({ length: 20 }, () => ["tEXt", text("k", "v")]) }),
    "a tEXt after the data": png({ after: [["tEXt", text("k", "v")]] }),
    "tIME of the wrong length": png({ before: [["tIME", Buffer.alloc(8)]] }),
    "two gAMA": png({ before: [["gAMA", Buffer.alloc(4)], ["gAMA", Buffer.alloc(4)]] }),
    "sRGB of the wrong length": png({ before: [["sRGB", Buffer.alloc(2)]] }),
  };
  for (const [label, bytes] of Object.entries(refused)) assert.throws(() => checkLogo(bytes), /damaged|not a PNG|larger|after its end/, label);
});

const entry = {
  name: "Battlefront Eternal | Planet Lightwave", protocol: 5, simulation: "bfe-sim-35", content: "c",
  rotation: ["swbf1/bes2:rep:conquest"], players: 0, maxPlayers: 32, relayPolicy: "auto",
  fingerprint: "sha-256 " + Array(32).fill("AB").join(":"), endpoints: [],
  sponsor: { name: "Alabama Lightwave", url: "https://alabamalightwave.com/" },
  location: "Alabama, US", description: "Plain text.",
};

async function fixture(t, options = {}) {
  let now = Date.now();
  const app = createMaster({ now: () => now, signingKey: identity().privateKey, ...options });
  await new Promise((r) => app.server.listen(0, "127.0.0.1", r));
  t.after(() => app.close());
  const base = `http://127.0.0.1:${app.server.address().port}`;
  const server = () => {
    const keys = identity();
    const id = keyId(keys.publicKey);
    const request = (path, method, value) => {
      const body = value === undefined ? "" : JSON.stringify(value);
      return fetch(base + path, { method, headers: { "x-bfe-notice": "2026-10-11", ...signedHeaders(keys, method, path, body, now) }, body: body || undefined });
    };
    return { id, request, beat: (value) => request("/v1/servers/" + id, "PUT", value), upload: (bytes) => request(`/v1/servers/${id}/logo`, "PUT", { png: bytes.toString("base64") }) };
  };
  const sponsor = (id, logo = null) => app.db.prepare("INSERT OR REPLACE INTO sponsors(server,logo,note,created) VALUES(?,?,?,?)").run(id, logo, "", now);
  const get = (path) => fetch(base + path, { headers: { "x-bfe-notice": "2026-10-11" } });
  return { app, server, sponsor, get, advance: (ms) => (now += ms) };
}

test("3: a name with control, separator or direction characters is refused; the live names register", async (t) => {
  const f = await fixture(t);
  for (const name of ["Battlefront Eternal | Planet Lightwave", "Battlefront Eternal | Planet Lightwave - Pro Duals",
    "Battlefront Eternal | Planet Lightwave - Mos Eisley Heroes 24/7", "銀河の戦場 サーバー", "Café Ñandú 🚀"]) {
    const r = await f.server().beat({ ...entry, name });
    assert.equal(r.status, 200, name);
    assert.equal((await r.json()).name, name);
  }
  for (const bad of ["\u0085", "\u0090", " ", " ", "‮", "‪", "⁦", "⁩", "‎", "‏", "؜", "\n", "\u007f"]) {
    const r = await f.server().beat({ ...entry, name: `Server${bad}Name` });
    assert.equal(r.status, 400, JSON.stringify(bad));
  }
  // Optional text with them is left out, the server stays listed.
  const r = await (await f.server().beat({ ...entry, description: "evil‮txt", sponsor: { name: "S x" } })).json();
  assert.equal(r.description, null);
  assert.equal(r.sponsor, null);
  assert.equal(r.name, entry.name);
});

function logoPng(n) {
  return png({ width: 8 + n, height: 8 });
}

test("5: unsponsoring takes the logo away at once, without waiting for a heartbeat", async (t) => {
  const f = await fixture(t);
  const s = f.server();
  const logo = logoPng(1);
  f.sponsor(s.id);
  await s.beat({ ...entry, logo: sha(logo) });
  assert.equal((await s.upload(logo)).status, 200);
  assert.equal((await (await f.get("/v1/servers")).json()).servers[0].logo, sha(logo));
  f.app.db.prepare("DELETE FROM sponsors WHERE server=?").run(s.id);
  assert.equal((await (await f.get("/v1/servers")).json()).servers[0].logo, undefined, "gone from the list");
  assert.equal((await f.get("/v1/logos/" + sha(logo))).status, 404, "no longer served");
  assert.equal(f.app.logos.size, 0, "bytes dropped");
});

test("5: a logo is cached briefly and privately, varying on the notice", async (t) => {
  const f = await fixture(t);
  const s = f.server();
  const logo = logoPng(2);
  f.sponsor(s.id);
  await s.beat({ ...entry, logo: sha(logo) });
  await s.upload(logo);
  const r = await f.get("/v1/logos/" + sha(logo));
  assert.equal(r.status, 200);
  assert.equal(r.headers.get("cache-control"), "private, max-age=300");
  assert.match(r.headers.get("vary") ?? "", /x-bfe-notice/i);
});

test("8a: a stale logo of a server gone from the list does not fill the store", async (t) => {
  const f = await fixture(t, { maxLogos: 1 });
  const a = f.server(), b = f.server();
  const la = logoPng(3), lb = logoPng(4);
  f.sponsor(a.id);
  f.sponsor(b.id);
  await a.beat({ ...entry, logo: sha(la) });
  assert.equal((await a.upload(la)).status, 200);
  f.advance(61000); // a's listing expires; nothing has swept yet
  await b.beat({ ...entry, logo: sha(lb) });
  const r = await b.upload(lb);
  assert.equal(r.status, 200, await r.clone().text());
});
