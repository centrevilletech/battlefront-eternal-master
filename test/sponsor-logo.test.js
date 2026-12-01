import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { deflateSync, crc32 } from "node:zlib";
import { identity, signedHeaders, keyId } from "../src/auth.js";
import { createMaster } from "../src/server.js";
import { checkLogo } from "../src/png.js";

// A PNG of `width` x `height` RGBA pixels, each chunk with its CRC.
export function png(width, height, { extra = [], colour = 6 } = {}) {
  const chunk = (type, data) => {
    const body = Buffer.concat([Buffer.from(type, "latin1"), data]);
    const out = Buffer.alloc(8 + data.length + 4);
    out.writeUInt32BE(data.length, 0);
    body.copy(out, 4);
    out.writeUInt32BE(crc32(body), 8 + data.length);
    return out;
  };
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8;
  ihdr[9] = colour;
  const channels = colour === 6 ? 4 : colour === 2 ? 3 : 1;
  const raw = Buffer.alloc(height * (1 + width * channels), 0x7f);
  for (let y = 0; y < height; y++) raw[y * (1 + width * channels)] = 0;
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk("IHDR", ihdr),
    ...extra.map(([type, data]) => chunk(type, data)),
    chunk("IDAT", deflateSync(raw)),
    chunk("IEND", Buffer.alloc(0)),
  ]);
}
const sha = (b) => createHash("sha256").update(b).digest("hex");

const entry = {
  name: "Sponsored server", protocol: 5, simulation: "bfe-sim-33", content: "c",
  rotation: ["swbf1/bes2:rep:conquest"], players: 0, maxPlayers: 32, relayPolicy: "auto",
  fingerprint: "sha-256 " + Array(32).fill("AB").join(":"), endpoints: [],
  sponsor: { name: "Alabama Lightwave", url: "https://alabamalightwave.com/", logo: "https://alabamalightwave.com/images/al-logo-white.png" },
};

async function fixture(t) {
  let now = Date.now();
  const app = createMaster({ now: () => now, signingKey: identity().privateKey, maxLogos: 2 });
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

test("a sponsored server's logo is uploaded once asked, listed by its hash and served from the directory", async (t) => {
  const f = await fixture(t);
  const s = f.server();
  const logo = png(64, 32);
  f.sponsor(s.id);
  const first = await (await s.request("/v1/servers", "POST", { ...entry, logo: sha(logo) })).json();
  assert.equal(first.logoWanted, true, "the directory asks for the bytes");
  assert.equal(first.logo, undefined, "nothing listed before the bytes are here");
  assert.equal(first.sponsor.logo, null, "the operator's own address never reaches players");
  const up = await s.upload(logo);
  assert.equal(up.status, 200, await up.clone().text());
  const listed = (await (await f.get("/v1/servers")).json()).servers[0];
  assert.equal(listed.logo, sha(logo));
  assert.equal(listed.logoWanted, undefined, "the listing never carries the request");
  const again = await (await s.beat({ ...entry, logo: sha(logo) })).json();
  assert.equal(again.logoWanted, undefined, "held: not asked again");
  assert.equal(again.logo, sha(logo));
  const served = await f.get("/v1/logos/" + sha(logo));
  assert.equal(served.status, 200);
  assert.equal(served.headers.get("content-type"), "image/png");
  assert.equal(served.headers.get("x-content-type-options"), "nosniff");
  assert.deepEqual(Buffer.from(await served.arrayBuffer()), logo, "the exact bytes");
  assert.equal((await fetch(served.url)).status, 428, "the online notice is required, as for the list");
});

test("an unsponsored server announcing a logo shows none, and its upload is refused", async (t) => {
  const f = await fixture(t);
  const s = f.server();
  const logo = png(16, 16);
  const r = await (await s.request("/v1/servers", "POST", { ...entry, logo: sha(logo) })).json();
  assert.equal(r.logoWanted, undefined);
  assert.equal(r.logo, undefined);
  assert.deepEqual(r.sponsor, { name: "Alabama Lightwave", url: "https://alabamalightwave.com/", logo: null }, "name and site stay as before");
  const up = await s.upload(logo);
  assert.equal(up.status, 403);
  assert.equal((await f.get("/v1/logos/" + sha(logo))).status, 404);
  assert.equal(f.app.logos.size, 0);
});

test("a pinned sponsorship shows only the approved logo; unsponsoring takes it away", async (t) => {
  const f = await fixture(t);
  const s = f.server();
  const approved = png(32, 32), other = png(33, 32);
  f.sponsor(s.id, sha(approved));
  const swapped = await (await s.request("/v1/servers", "POST", { ...entry, logo: sha(other) })).json();
  assert.equal(swapped.logoWanted, undefined, "another logo is not asked for");
  assert.equal((await s.upload(other)).status, 403);
  assert.equal((await (await s.beat({ ...entry, logo: sha(approved) })).json()).logoWanted, true);
  assert.equal((await s.upload(approved)).status, 200);
  assert.equal((await (await s.beat({ ...entry, logo: sha(approved) })).json()).logo, sha(approved));
  f.app.db.prepare("DELETE FROM sponsors WHERE server=?").run(s.id);
  const after = await (await s.beat({ ...entry, logo: sha(approved) })).json();
  assert.equal(after.logo, undefined, "gone from the next heartbeat");
  assert.equal((await f.get("/v1/logos/" + sha(approved))).status, 404, "and no longer served");
  f.app.sweep();
  assert.equal(f.app.logos.size, 0, "its bytes are dropped");
});

test("oversized, cut short, damaged, wrong type and mismatched logos are refused with a reason", async (t) => {
  const f = await fixture(t);
  const s = f.server();
  const cases = [
    ["too many pixels", png(1025, 16), /larger than 1024x512/],
    ["too tall", png(16, 513), /larger than 1024x512/],
    ["cut short", png(64, 64).subarray(0, 60), /cut short|damaged/],
    ["a JPEG", Buffer.concat([Buffer.from([0xff, 0xd8, 0xff, 0xe0]), Buffer.alloc(200)]), /not a PNG/],
    ["a GIF", Buffer.from("GIF89a" + "x".repeat(100)), /not a PNG/],
    ["an SVG", Buffer.from("<svg xmlns='http://www.w3.org/2000/svg'/>"), /not a PNG/],
  ];
  // Too big in bytes: a valid header, then 300 KB of an ancillary chunk.
  cases.push(["over 256 KB", png(16, 16, { extra: [["tEXt", Buffer.alloc(300 * 1024, 0x41)]] }), /larger than 256 KB/]);
  // A flipped byte in the image data: its CRC no longer matches.
  const flipped = png(16, 16);
  flipped[flipped.length - 20] ^= 0xff;
  cases.push(["damaged", flipped, /damaged/]);
  f.sponsor(s.id);
  for (const [label, bytes, reason] of cases) {
    assert.throws(() => checkLogo(bytes), reason, label);
    await s.beat({ ...entry, logo: sha(bytes) }).catch(() => {});
    if (!f.app.servers.has(s.id)) await s.request("/v1/servers", "POST", { ...entry, logo: sha(bytes) });
    const r = await s.upload(bytes);
    assert.ok([400, 413].includes(r.status), `${label}: ${r.status}`);
    f.advance(61000);
  }
  // Bytes other than the announced ones.
  await s.beat({ ...entry, logo: sha(png(8, 8)) });
  const r = await s.upload(png(9, 9));
  assert.equal(r.status, 400);
  assert.match((await r.json()).error, /does not match/);
  assert.equal(f.app.logos.size, 0, "nothing stored");
  assert.deepEqual(checkLogo(png(1024, 227)), { width: 1024, height: 227 }, "a wide banner logo is fine");
});

test("a server announcing no logo, or nonsense in its place, is listed as before", async (t) => {
  const f = await fixture(t);
  const s = f.server();
  f.sponsor(s.id);
  for (const logo of [undefined, null, 7, "nothex", "A".repeat(64), { sha256: "x" }]) {
    const r = await s.beat({ ...entry, logo });
    assert.ok([200, 201].includes(r.status) || r.status === 404);
    if (r.status === 404) {
      const p = await s.request("/v1/servers", "POST", { ...entry, logo });
      assert.equal(p.status, 201);
      const body = await p.json();
      assert.equal(body.logo, undefined);
      assert.equal(body.logoWanted, undefined);
    } else {
      const body = await r.json();
      assert.equal(body.logo, undefined);
      assert.equal(body.logoWanted, undefined);
    }
  }
});
