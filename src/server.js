import http from "node:http";
import net from "node:net";
import { chmodSync, unlinkSync } from "node:fs";
import { dashboard, globalBans, moderation } from "./moderation/routes.js";
import { install, prune } from "./moderation/store.js";
import { advertised } from "./moderation/policy.js";
import { accountNotice } from "./moderation/account.js";
import {
  randomBytes,
  createHash,
  createPrivateKey,
  createPublicKey,
} from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { WebSocketServer, WebSocket } from "ws";
import ipaddr from "ipaddr.js";
import { authenticate, keyId, turnCredentials } from "./auth.js";
import { checkLogo, LOGO_MAX_BYTES } from "./png.js";

const fail = (status, message) => Object.assign(new Error(message), { status });
const text = (x, n = 80) => {
  if (
    typeof x !== "string" ||
    !x.length ||
    x.length > n ||
    // C0 and C1 controls, line and paragraph separators and the characters that turn text
    // direction: a name drawn with them breaks the browser's rows or reads as something else.
    /[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/.test(x)
  )
    throw fail(400, "invalid text");
  return x;
};
const integer = (x, max) => {
  if (!Number.isInteger(x) || x < 0 || x > max)
    throw fail(400, "invalid count");
  return x;
};
export function address(value) {
  const ip = ipaddr.process(value);
  return ip.toNormalizedString();
}
function bucketAddress(value) {
  const ip = ipaddr.process(value);
  return ip.kind() === "ipv6" ? ip.parts.slice(0, 4).join(":") : ip.toString();
}
function sameAddress(a, b) {
  try {
    return address(a) === address(b);
  } catch {
    return false;
  }
}
// What the server browser shows (the server's src/browser-info.js): a value
// that does not check out is left out rather than the listing refused.
const optional = (check) => {
  try {
    return check();
  } catch {
    return null;
  }
};
const https = (x) => {
  const url = new URL(text(x, 512));
  if (url.protocol !== "https:" || url.username || url.password)
    throw fail(400, "invalid url");
  return url.href;
};
const slug = (x) => {
  if (typeof x !== "string" || !/^[a-z0-9_-]{1,64}$/i.test(x))
    throw fail(400, "invalid name");
  return x;
};
// A battle's map: the 2004 game's bare id, or the 2005 game's qualified one.
const battleMap = (x) => {
  if (typeof x !== "string" || !/^(swbf2\/)?[a-z0-9_-]{1,64}$/i.test(x))
    throw fail(400, "invalid name");
  return x;
};
// A released client reads these as text and refuses the whole server list
// over a null, so a field that is absent or does not check out is left out
// of the object rather than written as null.
const leftOut = (check) => optional(check) ?? undefined;
const GAMES = ["swbf1", "swbf2"];
// The games the server's playlist needs: one or two distinct known ids.
const gamesOf = (x) => {
  if (!Array.isArray(x) || x.length < 1 || x.length > GAMES.length) return undefined;
  if (!x.every((g) => GAMES.includes(g)) || new Set(x).size !== x.length) return undefined;
  return [...x];
};
// The battle a player loads for a server: the keys bfeserver writes into a
// battle query (rust/bfe-server config.rs: query_for_rotation_family,
// with_friendly_fire, with_ai_settings; local_server.rs: with_match_param),
// each value checked. A key this directory does not know is left out on its
// own (a newer server's rule must not cost the whole query); a known key with
// a bad value, a repeated known key, or a missing or bad map refuses it.
const whole = (low, high) => (v) => /^\d{1,6}$/.test(v) && Number(v) >= low && Number(v) <= high;
const word = (re) => (v) => re.test(v);
const BATTLE_KEYS = {
  // A Battlefront II battle names its map with the game's prefix: swbf2/tat2.
  // The prefix is lower case only: clients read no other spelling as the second game.
  map: word(/^(?:swbf2\/)?[A-Za-z0-9_-]{1,64}$/),
  side: word(/^[a-z0-9_-]{1,64}$/i),
  mission: word(/^[a-z0-9_-]{1,64}$/i),
  era: word(/^(cw|gcw)$/),
  mode: word(/^[a-z0-9_]{1,32}$/),
  ai: word(/^(classic|enhanced|off)$/),
  seed: word(/^\d{1,10}$/),
  match: word(/^[a-f0-9]{32}$/),
  ff: word(/^[01]$/),
  padAimAssist: word(/^[01]$/),
  tier: word(/^(easy|medium|hard)$/),
  bots: whole(0, 64),
  time: whole(0, 600),
  limit: whole(1, 100000),
  reinf: whole(1, 1000),
  heroes: whole(0, 1),
  heroUnlock: whole(0, 1),
  heroPoints: whole(0, 1000),
  heroSeconds: whole(0, 3600),
  heroAssign: whole(0, 2),
  heroReturn: whole(0, 3600),
  // The host's spawn rules: spawn protection seconds (sp=1..10), a Battlefront II battle's spawn wave (wave=0..30).
  sp: whole(0, 10),
  wave: whole(0, 30),
};
// At most this many pairs are read; a key or value longer than these is refused.
const QUERY_PAIRS = 48, KEY_CHARS = 32, VALUE_CHARS = 96;
// The query is kept as the server wrote it (no re-encoding: a client splits
// it on & and = and reads swbf2/tat2 as written); only its kept pairs remain.
export function battleQuery(value) {
  if (typeof value !== "string" || value.length > 512 || !value.startsWith("?"))
    throw fail(400, "invalid query");
  const raw = value.slice(1).split("&").filter((pair) => pair !== "");
  if (raw.length > QUERY_PAIRS) throw fail(400, "invalid query");
  const kept = new Map();
  for (const pair of raw) {
    const at = pair.indexOf("=");
    const key = at < 0 ? pair : pair.slice(0, at);
    const v = at < 0 ? "" : pair.slice(at + 1);
    if (key.length > KEY_CHARS || v.length > VALUE_CHARS) throw fail(400, "invalid query");
    if (!Object.hasOwn(BATTLE_KEYS, key)) continue;
    if (!BATTLE_KEYS[key](v) || kept.has(key)) throw fail(400, "invalid query");
    kept.set(key, v);
  }
  if (!kept.has("map")) throw fail(400, "invalid query");
  return "?" + [...kept].map(([key, v]) => `${key}=${v}`).join("&");
}
export function listing(value, owner, caller) {
  const policy = value.relayPolicy ?? "auto";
  if (!["auto", "never", "always"].includes(policy))
    throw fail(400, "invalid relay policy");
  const endpoints = Array.isArray(value.endpoints) ? value.endpoints : [];
  if (endpoints.length > 4) throw fail(400, "too many endpoints");
  const safe =
    policy === "always"
      ? []
      : endpoints.map((e) => {
          // Only the source address is accepted without a separate signed
          // reachability proof; an endpoint naming none is at it.
          const at = e.address ?? caller;
          if (
            !sameAddress(at, caller) ||
            ipaddr.process(at).range() !== "unicast"
          )
            throw fail(400, "endpoint must be public request source");
          if (!["udp", "webrtc"].includes(e.transport))
            throw fail(400, "unsupported endpoint");
          return {
            address: address(at),
            port:
              integer(e.port, 65535) ||
              (() => {
                throw fail(400, "invalid port");
              })(),
            transport: e.transport,
            verified: false,
          };
        });
  const rotation = value.rotation;
  if (!Array.isArray(rotation) || rotation.length < 1 || rotation.length > 64)
    throw fail(400, "invalid rotation");
  const maps = rotation.map((m) => {
    text(m, 100);
    if (!/^swbf[12]\/[a-z0-9_-]+:[a-z0-9_-]+:[a-z0-9_-]+$/.test(m))
      throw fail(400, "invalid map");
    return m;
  });
  const players = integer(value.players, 128),
    maxPlayers = integer(value.maxPlayers, 128);
  if (!maxPlayers || players > maxPlayers)
    throw fail(400, "invalid player counts");
  const fingerprint = text(value.fingerprint, 120);
  if (!/^sha-256 (?:[A-Fa-f0-9]{2}:){31}[A-Fa-f0-9]{2}$/.test(fingerprint))
    throw fail(400, "invalid transport fingerprint");
  return {
    id: owner.id,
    publicKey: owner.publicKey,
    name: text(value.name),
    protocol: integer(value.protocol, 65535),
    simulation: text(value.simulation, 128),
    content: text(value.content, 128),
    rotation: maps,
    players,
    maxPlayers,
    relayPolicy: policy,
    endpoints: safe,
    fingerprint,
    location: value.location == null ? null : text(value.location, 80),
    description:
      value.description == null
        ? null
        : optional(() => text(value.description, 280)),
    sponsor:
      value.sponsor == null
        ? null
        : optional(() => ({
            name: text(value.sponsor.name, 60),
            url: value.sponsor.url == null ? null : optional(() => https(value.sponsor.url)),
            // A logo is never an address of the operator's: players' clients
            // would fetch it from a host this directory does not run. A
            // sponsored server's logo is carried as `logo` (its hash) instead,
            // served from here (see /v1/logos).
            logo: null,
          })),
    query: value.query == null ? null : optional(() => battleQuery(value.query)),
    // Only a 2005 battle names its game; a 2004 battle never has the key.
    // The map is what identifies a battle (no valid map, no battle); the
    // other members are each left out when absent or not valid, never null.
    battle:
      value.battle == null
        ? null
        : optional(() => {
            const b = value.battle;
            const parts = {
              family: b.family === "swbf2" ? "swbf2" : undefined,
              map: battleMap(b.map),
              mapName: leftOut(() => text(b.mapName, 60)),
              side: leftOut(() => slug(b.side)),
              era: ["cw", "gcw"].includes(b.era) ? b.era : undefined,
              mode: leftOut(() => slug(b.mode)),
            };
            return Object.fromEntries(Object.entries(parts).filter(([, v]) => v !== undefined));
          }),
    bots: typeof value.bots === "boolean" ? value.bots : null,
    autoAssignTeams:
      typeof value.autoAssignTeams === "boolean" ? value.autoAssignTeams : null,
    uptime:
      Number.isSafeInteger(value.uptime) && value.uptime >= 0 && value.uptime <= 3650 * 86400
        ? value.uptime
        : null,
    // Written only when true: a locked server, never what its password is.
    ...(value.password === true ? { password: true } : {}),
    // The games the playlist needs, for a server that says (2005 playlists).
    ...(gamesOf(value.games) ? { games: gamesOf(value.games) } : {}),
    // The host's rules, for GAME INFO, each only when the server says it and it checks out:
    // team damage on or off, spawn protection seconds (0 to 10), a Battlefront II spawn wave (0 to 30).
    ...(typeof value.friendlyFire === "boolean" ? { friendlyFire: value.friendlyFire } : {}),
    ...(Number.isInteger(value.spawnProtection) && value.spawnProtection >= 0 && value.spawnProtection <= 10
      ? { spawnProtection: value.spawnProtection } : {}),
    ...(Number.isInteger(value.spawnWave) && value.spawnWave >= 0 && value.spawnWave <= 30
      ? { spawnWave: value.spawnWave } : {}),
  };
}

// A direct server's heartbeats come over IPv4 and IPv6 in turn, each naming
// its game port at the address it comes from: the listing keeps the last
// endpoint each family showed (for the same port and transport) while it is
// fresh, so players on either family can reach and time it.
export function mergeEndpoints(item, previous, at) {
  const seen = { ...(previous ?? {}) };
  for (const e of item.endpoints) seen[`${ipaddr.process(e.address).kind()}:${e.transport}:${e.port}`] = { endpoint: e, at };
  const wanted = new Set(item.endpoints.map((e) => `${e.transport}:${e.port}`));
  const kept = Object.fromEntries(Object.entries(seen).filter(([key, value]) => at - value.at <= 90000 && wanted.has(key.slice(key.indexOf(":") + 1))));
  return { endpoints: Object.values(kept).map((value) => value.endpoint), seen: kept };
}
export function createMaster(options = {}) {
  const now = options.now ?? Date.now,
    ttl = 60000,
    maxServers = options.maxServers ?? 2000;
  const db = new DatabaseSync(options.database ?? ":memory:");
  db.exec(
    `PRAGMA journal_mode=WAL; CREATE TABLE IF NOT EXISTS reports(id INTEGER PRIMARY KEY, reporter TEXT NOT NULL, target TEXT NOT NULL, reason TEXT NOT NULL, created INTEGER NOT NULL); CREATE TABLE IF NOT EXISTS bans(player TEXT PRIMARY KEY, reason TEXT NOT NULL, expires INTEGER NOT NULL); CREATE TABLE IF NOT EXISTS sponsors(server TEXT PRIMARY KEY, logo TEXT, note TEXT NOT NULL DEFAULT '', created INTEGER NOT NULL);`,
  );
  install(db);
  const servers = new Map(),
    nonces = new Map(),
    rates = new Map(),
    tickets = new Map(),
    sockets = new Map(),
    readiness = new Map(),
    // Sponsored servers' logos by SHA-256: only ever bytes that passed checkLogo.
    logos = new Map(),
    maxLogos = options.maxLogos ?? 64;
  // The directory decides which servers are sponsored (src/admin.js sponsor):
  // a server's own announcement of a logo shows nothing without that. A
  // sponsorship may pin one logo by its hash.
  const sponsorOf = (id) => db.prepare("SELECT logo FROM sponsors WHERE server=?").get(id);
  const logoAllowed = (id, hash) => {
    if (!hash) return false;
    const row = sponsorOf(id);
    return !!row && (!row.logo || row.logo === hash);
  };
  const noticeVersion = options.noticeVersion ?? "2026-10-11";
  const trusted = new Set((options.trustedProxies ?? []).map(address));
  const signingKey = options.signingKey
    ? createPrivateKey(options.signingKey)
    : null;
  const publicKey = signingKey
    ? createPublicKey(signingKey)
        .export({ format: "der", type: "spki" })
        .toString("base64")
    : null;
  const wss = new WebSocketServer({
    noServer: true,
    maxPayload: 32768,
    perMessageDeflate: false,
  });
  let nextPrune = 0;
  function sweep() {
    const t = now();
    for (const [id, s] of servers) if (s.expires <= t) servers.delete(id);
    let networkGrants;
    for (const [id, entry] of servers) {
      if (!entry.listing.moderation) continue;
      networkGrants ??= new Map(db.prepare("SELECT principal,scope FROM trust_roles WHERE role='server'")
        .all().map((row) => [row.principal, row.scope]));
      if (networkGrants.get(id) !== entry.listing.moderation.network) delete entry.listing.moderation;
    }
    // A sponsorship taken away (or pinned to another logo) takes the logo away at once,
    // without waiting for the server's next heartbeat.
    for (const [id, s] of servers)
      if (s.logo && !logoAllowed(id, s.logo)) {
        s.logo = null;
        delete s.listing.logo;
      }
    // A logo no listed server announces any more is dropped.
    const announced = new Set([...servers.values()].map((s) => s.logo));
    for (const hash of logos.keys()) if (!announced.has(hash)) logos.delete(hash);
    for (const m of [nonces, tickets, rates, readiness])
      for (const [k, v] of m)
        if ((typeof v === "number" ? v : v.expires) <= t) m.delete(k);
    if (t >= nextPrune) {
      nextPrune = t + 10000;
      prune(db, t);
      db.prepare("DELETE FROM reports WHERE created < ?").run(t - 30 * 86400000);
    }
  }
  const cleaner = setInterval(sweep, 10000);
  cleaner.unref();
  function caller(req) {
    let ip = address(req.socket.remoteAddress);
    if (trusted.has(ip)) {
      const forwarded = req.headers["x-real-ip"];
      if (typeof forwarded !== "string")
        throw fail(400, "proxy client address missing");
      try {
        ip = address(forwarded);
      } catch {
        throw fail(400, "invalid proxy address");
      }
    }
    return ip;
  }
  function limit(key, max = 120) {
    const t = now();
    let item = rates.get(key);
    if (!item || item.expires <= t) {
      if (rates.size >= 20000) throw fail(503, "rate capacity");
      item = { count: 0, expires: t + 60000 };
      rates.set(key, item);
    }
    if (++item.count > max) throw fail(429, "rate limit");
  }
  function consent(req) {
    if (req.headers["x-bfe-notice"] !== noticeVersion)
      throw fail(428, "online notice acknowledgment required");
  }
  function send(res, status, data, restricted = false) {
    const body = JSON.stringify(data);
    res.writeHead(status, {
      "content-type": "application/json",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      ...(restricted ? { "cross-origin-resource-policy": "same-origin" } : { "access-control-allow-origin": "*" }),
    });
    res.end(body);
  }
  async function body(req, max = 32768) {
    const chunks = [];
    let size = 0;
    for await (const part of req) {
      size += part.length;
      if (size > max) throw fail(413, "request too large");
      chunks.push(part);
    }
    return Buffer.concat(chunks).toString("utf8");
  }
  function owner(req, raw) {
    try {
      return authenticate(req, raw, nonces, now());
    } catch {
      throw fail(401, "invalid or replayed signature");
    }
  }
  const server = http.createServer(async (req, res) => {
    let restricted = false;
    try {
      const ip = caller(req),
        url = new URL(req.url, "http://localhost"),
        path = url.pathname;
      restricted = path.startsWith("/v1/moderation/");
      limit(`ip:${bucketAddress(ip)}`);
      if (req.method === "OPTIONS") {
        if (restricted) {
          res.writeHead(204, { "cache-control": "no-store" });
          res.end();
          return;
        }
        res.writeHead(204, {
          "access-control-allow-origin": "*",
          "access-control-allow-methods": "GET,POST,PUT,DELETE,OPTIONS",
          "access-control-allow-headers":
            "content-type,x-bfe-key,x-bfe-time,x-bfe-nonce,x-bfe-signature,x-bfe-notice",
        });
        res.end();
        return;
      }
      if (req.method === "GET" && dashboard(path, res)) return;
      if (req.method === "GET" && path === "/healthz")
        return send(res, 200, {
          ok: true,
          service: "battlefront-eternal-master",
          version: "0.1.0",
        });
      if (req.method === "GET" && path === "/v1/info")
        return send(res, 200, {
          name: "Battlefront Eternal",
          protocol: 1,
          noticeVersion,
          moderation: { version: 1, accountNotice, evidenceRetentionDays: 30 },
          publicKey,
          operator: options.operator ?? "Josh Lambert",
          contact:
            options.contact ??
            "https://github.com/centrevilletech/battlefront-eternal-master/issues",
          privacy: {
            text: "Online play processes your IP address for connectivity and abuse prevention. Independent servers and relays process connection metadata. Location sharing is optional.",
            ipRetention:
              "In-memory connection and rate-limit state only; web proxy logs follow the operator policy.",
            reportsRetentionDays: 30,
          },
          relays: options.turnUrls ?? [],
          limits: {
            heartbeatSeconds: 20,
            expirySeconds: 60,
            httpsOnlyNetworksSupported: false,
          },
        });
      if (req.method === "GET" && path === "/v1/whoami") {
        consent(req);
        return send(res, 200, { address: ip, family: ipaddr.parse(ip).kind() });
      }
      if (req.method === "GET" && path === "/v1/servers") {
        consent(req);
        sweep();
        const list = [...servers.values()].map((s) => s.listing);
        const tag =
          '"' +
          createHash("sha256").update(JSON.stringify(list)).digest("hex") +
          '"';
        res.setHeader("etag", tag);
        if (req.headers["if-none-match"] === tag) {
          res.writeHead(304);
          res.end();
          return;
        }
        return send(res, 200, { servers: list });
      }
      const match = path.match(/^\/v1\/servers\/([a-f0-9]{64})$/);
      if (req.method === "GET" && match) {
        consent(req);
        sweep();
        const s = servers.get(match[1]);
        if (!s) throw fail(404, "server not found");
        return send(res, 200, s.listing);
      }
      // A sponsored server's logo, for players' clients: the exact bytes the
      // server uploaded and checkLogo passed, while a listed sponsored server
      // shows it. Players fetch logos from here only, never from a server's host.
      const logoPath = path.match(/^\/v1\/logos\/([a-f0-9]{64})$/);
      if (req.method === "GET" && logoPath) {
        consent(req);
        sweep();
        const hash = logoPath[1];
        const shown = [...servers.values()].some((s) => s.listing.logo === hash);
        const bytes = shown && logos.get(hash);
        if (!bytes) throw fail(404, "logo not found");
        res.writeHead(200, {
          "content-type": "image/png",
          "content-length": bytes.length,
          // Briefly and privately: a logo taken away is gone from caches within minutes.
          "cache-control": "private, max-age=300",
          vary: "x-bfe-notice",
          etag: `"${hash}"`,
          "x-content-type-options": "nosniff",
          "content-security-policy": "default-src 'none'",
          "access-control-allow-origin": "*",
        });
        res.end(bytes);
        return;
      }
      if (req.method === "GET" && path === "/v1/bans") {
        consent(req);
        return send(res, 200, globalBans(db, now(), signingKey, publicKey));
      }
      if (!["POST", "PUT", "DELETE"].includes(req.method))
        throw fail(404, "not found");
      consent(req);
      const logoUpload = req.method === "PUT" && path.match(/^\/v1\/servers\/([a-f0-9]{64})\/logo$/);
      // A logo upload is the PNG in base64 in a JSON object; every other request stays small.
      if (logoUpload) {
        // The large body is read only for the one server that may send it: listed, sponsored,
        // its announced logo not held yet, named by the key in the request, and a few times a
        // minute from one address. Everything else is turned away before a byte is kept.
        const wanted = servers.get(logoUpload[1]),
          key = req.headers["x-bfe-key"];
        if (typeof key !== "string" || key.length !== 60 || keyId(key) !== logoUpload[1])
          throw fail(403, "not your server");
        if (!wanted || wanted.expires <= now()) throw fail(404, "register the server first");
        if (!wanted.logo || !logoAllowed(logoUpload[1], wanted.logo))
          throw fail(403, "logo not shown: this server is not sponsored here, or its logo is not the approved one");
        if (logos.has(wanted.logo)) return send(res, 200, { ok: true, logo: wanted.logo });
        limit(`logo-ip:${bucketAddress(ip)}`, 6);
      }
      const maxSize = path === "/v1/moderation/reports" ? 40960 : 32768;
      const raw = await body(req, logoUpload ? Math.ceil((LOGO_MAX_BYTES * 4) / 3) + 1024 : maxSize),
        auth = owner(req, raw);
      limit(`key:${auth.id}`, 120);
      let data = {};
      try {
        data = raw ? JSON.parse(raw) : {};
      } catch {
        throw fail(400, "invalid JSON");
      }
      if (!data || Array.isArray(data) || typeof data !== "object")
        throw fail(400, "invalid object");
      if (req.method === "POST" && restricted) {
        return send(res, 200, moderation({
          db, now: now(), ip: bucketAddress(ip), path, auth, nonce: req.headers["x-bfe-nonce"],
          limit, data, signingKey, publicKey,
        }), true);
      }
      if (
        (path === "/v1/servers" && req.method === "POST") ||
        (match && req.method === "PUT")
      ) {
        if (match && match[1] !== auth.id) throw fail(403, "not your server");
        if (!servers.has(auth.id) && servers.size >= maxServers)
          throw fail(503, "directory full");
        const perAddress = [...servers.values()].filter(
          (s) => s.ip === ip && s.listing.id !== auth.id,
        ).length;
        if (perAddress >= 8) throw fail(429, "server limit for address");
        const item = listing(data, auth, ip);
        const policy = advertised(db, auth.id, data.moderation);
        if (policy) item.moderation = policy;
        const { endpoints, seen } = mergeEndpoints(item, servers.get(auth.id)?.seen, now());
        item.endpoints = endpoints;
        // The logo the server announces (its PNG's SHA-256): listed only for a
        // server this directory sponsors, once the bytes are here and checked.
        const logo = typeof data.logo === "string" && /^[a-f0-9]{64}$/.test(data.logo) ? data.logo : null;
        const allowed = logoAllowed(auth.id, logo);
        if (allowed && logos.has(logo)) item.logo = logo;
        const before = servers.get(auth.id);
        const current = before && before.expires > now() ? before : null;
        servers.set(auth.id, {
          listing: item, ip, expires: now() + ttl, seen, logo: allowed ? logo : null,
          // For the host-only operator view (src/admin.js servers), never the public list:
          // when the server was first listed and the address of each family it heartbeats from.
          since: current?.since ?? now(),
          addresses: { ...current?.addresses, [ipaddr.parse(ip).kind()]: { address: ip, at: now() } },
        });
        // Asks the server for the bytes when it may show a logo not held yet;
        // older servers ignore the key, and the listing never carries it.
        return send(res, match ? 200 : 201, allowed && !logos.has(logo) ? { ...item, logoWanted: true } : item);
      }
      if (logoUpload) {
        if (logoUpload[1] !== auth.id) throw fail(403, "not your server");
        const listed = servers.get(auth.id);
        if (!listed || listed.expires <= now()) throw fail(404, "register the server first");
        if (!listed.logo || !logoAllowed(auth.id, listed.logo)) throw fail(403, "logo not shown: this server is not sponsored here, or its logo is not the approved one");
        limit(`logo:${auth.id}`, 4);
        if (typeof data.png !== "string" || !/^[A-Za-z0-9+/]*={0,2}$/.test(data.png)) throw fail(400, "logo is not a PNG");
        const bytes = Buffer.from(data.png, "base64");
        if (bytes.length > LOGO_MAX_BYTES) throw fail(400, "logo larger than 256 KB");
        if (createHash("sha256").update(bytes).digest("hex") !== listed.logo)
          throw fail(400, "logo does not match the one announced");
        checkLogo(bytes);
        // Logos of servers gone from the list or no longer sponsored do not take room.
        sweep();
        if (!logos.has(listed.logo) && logos.size >= maxLogos) throw fail(503, "logo storage full");
        logos.set(listed.logo, bytes);
        listed.listing.logo = listed.logo;
        return send(res, 200, { ok: true, logo: listed.logo });
      }
      if (match && req.method === "DELETE") {
        if (match[1] !== auth.id) throw fail(403, "not your server");
        servers.delete(auth.id);
        return send(res, 200, { ok: true });
      }
      if (path === "/v1/relay-credentials" && req.method === "POST") {
        if (!options.turnSecret || !options.turnUrls?.length)
          throw fail(503, "relay unavailable");
        const target =
          typeof data.serverId === "string" && servers.get(data.serverId);
        if (!target || target.expires <= now())
          throw fail(404, "register or select an active server first");
        if (target.listing.relayPolicy === "never")
          throw fail(403, "server disables relay");
        let allocationId = auth.id;
        if (data.peerId !== undefined) {
          if (data.serverId !== auth.id || !/^[a-f0-9]{64}$/.test(data.peerId) ||
              (routes.get(`route:${data.peerId}:${auth.id}`) ?? 0) <= now())
            throw fail(403, "server credentials require an active incoming offer");
          limit(`relay-host:${auth.id}`, Math.min(128, target.listing.maxPlayers * 2));
          limit(`relay-host-ip:${bucketAddress(ip)}`, 128);
          limit(`relay-pair:${auth.id}:${data.peerId}`, 2);
          allocationId += ':' + data.peerId;
        } else {
          limit(`relay:${auth.id}`, 6);
          limit(`relay-ip:${bucketAddress(ip)}`, 24);
        }
        return send(res, 200, {
          ...turnCredentials(options.turnSecret, allocationId, now()),
          urls: options.turnUrls,
        });
      }
      if (path === "/v1/signal-ticket" && req.method === "POST") {
        limit(`ticket:${auth.id}`, 6);
        if (tickets.size >= 4096) throw fail(503, "signaling full");
        const ticket = randomBytes(32).toString("base64url");
        tickets.set(ticket, { id: auth.id, expires: now() + 30000 });
        return send(res, 200, { ticket, expires: now() + 30000 });
      }
      if (path === "/v1/reports" && req.method === "POST") {
        limit(`report:${auth.id}`, 3);
        limit(`report-ip:${bucketAddress(ip)}`, 10);
        if (!/^[a-f0-9]{64}$/.test(data.target))
          throw fail(400, "invalid target");
        const total = db.prepare("SELECT count(*) n FROM reports").get().n;
        if (total >= 100000) throw fail(503, "report capacity");
        db.prepare(
          "INSERT INTO reports(reporter,target,reason,created) VALUES(?,?,?,?)",
        ).run(auth.id, data.target, text(data.reason, 1000), now());
        return send(res, 201, { ok: true });
      }
      throw fail(404, "not found");
    } catch (error) {
      if (!res.headersSent)
        send(res, error.status ?? 500, {
          error: error.status ? error.message : "internal error",
        }, restricted);
      else res.destroy();
    }
  });
  server.requestTimeout = 10000;
  server.headersTimeout = 10000;
  server.maxHeadersCount = 40;
  server.on("upgrade", (req, socket, head) => {
    try {
      const url = new URL(req.url, "http://localhost");
      if (url.pathname !== "/v1/signal") throw Error();
      limit(`ws:${bucketAddress(caller(req))}`, 64);
      const token = url.searchParams.get("ticket"),
        ticket = tickets.get(token);
      tickets.delete(token);
      if (!ticket || ticket.expires <= now() || sockets.size >= 4096)
        throw Error();
      wss.handleUpgrade(req, socket, head, (ws) => {
        sockets.get(ticket.id)?.close(4000, "replaced");
        sockets.set(ticket.id, ws);
        ws.alive = true;
        ws.on("pong", () => (ws.alive = true));
        ws.on("message", (raw, isBinary) => {
          try {
            if (isBinary) throw Error();
            limit(`signal:${ticket.id}`, 180);
            const message = JSON.parse(raw.toString());
            if (
              !/^[a-f0-9]{64}$/.test(message.to) ||
              !["offer", "answer", "candidate", "reject", "matchProbe", "matchReady"].includes(
                message.type,
              ) ||
              typeof message.payload !== "string" ||
              message.payload.length > 24000
            )
              throw Error();
            // Match readiness must work after the old match's ICE route expires.
            // Its one-shot reply permission never authorizes SDP, ICE or TURN.
            if (message.type === "matchProbe" || message.type === "matchReady") {
              const probe = message.type === "matchProbe";
              const value = JSON.parse(message.payload);
              if (!value || value.type !== message.type || Object.keys(value).length !== 3 ||
                  typeof value[message.type] !== 'string' || typeof value.nonce !== 'string' ||
                  !/^[a-f0-9]{32}$/.test(value[message.type]) || !/^[a-f0-9]{32}$/.test(value.nonce)) throw Error();
              const host = probe ? message.to : ticket.id;
              const client = probe ? ticket.id : message.to;
              const listed = servers.get(host);
              if (!listed || listed.expires <= now()) throw Error();
              const key = `${host}:${client}`;
              if (probe) {
                limit(`readiness:${ticket.id}`, 30);
                if (!readiness.has(key) && readiness.size >= 10000) throw Error();
                readiness.set(key, { token: value.matchProbe, nonce: value.nonce, expires: now() + 10000 });
              } else {
                const pending = readiness.get(key);
                // A timed-out probe may be superseded before its answer arrives.
                // Discard it without disconnecting the host's shared socket.
                if (!pending || pending.expires <= now() || pending.token !== value.matchReady || pending.nonce !== value.nonce) return;
                readiness.delete(key);
              }
            } else {
              // A client may contact a listed server. Replies require an existing offer route.
              const route = `route:${message.to}:${ticket.id}`,
                outbound = `route:${ticket.id}:${message.to}`;
              if (message.type === "offer") {
                const target = servers.get(message.to);
                if (!target || target.expires <= now()) throw Error();
                if (routes.size >= 10000) throw Error();
                routes.set(outbound, now() + 120000);
              } else if (
                (routes.get(route) ?? 0) <= now() &&
                (routes.get(outbound) ?? 0) <= now()
              )
                throw Error();
            }
            const target = sockets.get(message.to);
            if (!target || target.readyState !== WebSocket.OPEN) return;
            if (target.bufferedAmount > 65536) {
              target.close(4008, "backpressure");
              return;
            }
            target.send(
              JSON.stringify({
                from: ticket.id,
                type: message.type,
                payload: message.payload,
              }),
            );
          } catch {
            ws.close(1008, "invalid signal");
          }
        });
        ws.on("error", () => {});
        ws.on("close", () => {
          if (sockets.get(ticket.id) === ws) sockets.delete(ticket.id);
        });
      });
    } catch {
      socket.end("HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n");
    }
  });
  const routes = new Map();
  const heartbeat = setInterval(() => {
    for (const ws of sockets.values()) {
      if (!ws.alive) ws.terminate();
      else {
        ws.alive = false;
        ws.ping();
      }
    }
    for (const [k, v] of routes) if (v <= now()) routes.delete(k);
  }, 30000);
  heartbeat.unref();
  // The host-only operator view (src/admin.js servers): each listed server with the address
  // it registers from, which the public list never shows unless the server offers it as an
  // endpoint. It is read from memory over a local socket that only the master's own user can
  // open (no HTTP port), and nothing of it is written down.
  function operatorView() {
    sweep();
    const t = now();
    return [...servers].map(([id, s]) => ({
      id,
      name: s.listing.name,
      addresses: Object.fromEntries(
        Object.entries(s.addresses ?? {})
          .filter(([, a]) => t - a.at <= ttl)
          .map(([kind, a]) => [kind, a.address]),
      ),
      listedSince: new Date(s.since).toISOString(),
      lastHeartbeat: new Date(s.expires - ttl).toISOString(),
      players: s.listing.players,
      maxPlayers: s.listing.maxPlayers,
      battle: s.listing.battle?.map ?? null,
      relayPolicy: s.listing.relayPolicy,
      endpoints: s.listing.endpoints.map((e) => `${e.address} ${e.transport}/${e.port}`),
      signaling: sockets.has(id),
    }));
  }
  let admin = null;
  if (options.adminSocket) {
    const path = options.adminSocket;
    // A socket the directory cannot open is reported, never a reason to stop listing servers.
    const report = (error) => console.error(`admin socket ${path}: ${error.message}`);
    try {
      unlinkSync(path);
    } catch (error) {
      if (error.code !== "ENOENT") report(error);
    }
    admin = net.createServer((connection) => {
      connection.on("error", () => {});
      try {
        connection.end(JSON.stringify({ now: new Date(now()).toISOString(), servers: operatorView() }) + "\n");
      } catch (error) {
        connection.destroy();
        report(error);
      }
    });
    admin.on("error", report);
    admin.listen(path, () => {
      try {
        chmodSync(path, 0o600);
      } catch (error) {
        report(error);
      }
    });
    admin.unref();
  }
  return {
    server,
    db,
    servers,
    logos,
    sweep,
    async close() {
      clearInterval(cleaner);
      clearInterval(heartbeat);
      for (const ws of sockets.values()) ws.terminate();
      wss.close();
      if (admin) await new Promise((r) => admin.close(() => r()));
      await new Promise((r) => server.close(r));
      db.close();
    },
  };
}
