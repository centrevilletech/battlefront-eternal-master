import { createPublicKey, verify } from "node:crypto";
import { DAY, check, exact, key, log, reason, reference, scope, whole } from "./store.js";

const counters = [
  "accepted", "rejected", "presses", "late", "future", "outsideLife", "requestedP50Ticks",
  "requestedP99Ticks", "views", "limitedViews", "divergentAim", "droppedControls",
];
function samples(rows, max, first, last) {
  check(Array.isArray(rows) && rows.length <= max, "invalid samples");
  let previous = first - 1;
  for (const row of rows) {
    exact(row, [...counters, "tick", "enforcing", "rewindTicks", "rttMs"]);
    check(whole(row.tick) > previous && row.tick <= last, "invalid sample time");
    previous = row.tick;
    for (const field of counters) whole(row[field]);
    check(typeof row.enforcing === "boolean");
    check(Number.isFinite(row.rewindTicks) && row.rewindTicks >= 0 && row.rewindTicks <= 60);
    check(row.rttMs === null || (Number.isFinite(row.rttMs) && row.rttMs >= 0 && row.rttMs <= 3600000));
  }
}

export function validate(payload, now) {
  let value;
  try { value = JSON.parse(payload); } catch { check(false, "invalid evidence"); }
  exact(value, ["v", "network", "server", "token", "game", "map", "tick", "created", "target",
    "reason", "before", "after", "track"]);
  check(value.v === 1 && ["swbf1", "swbf2"].includes(value.game), "unsupported evidence");
  check(typeof value.map === "string" && /^[a-zA-Z0-9_.:/-]{1,96}$/.test(value.map), "invalid map");
  scope(value.network);
  key(value.server);
  key(value.target);
  key(value.token);
  reason(value.reason);
  const created = whole(value.created) * 1000;
  check(created >= now - 30 * DAY && created <= now + 60000, "expired evidence");
  // Includes the grace minute for reporting players who recently disconnected.
  const tick = whole(value.tick);
  samples(value.before, 31, tick - 5640, tick);
  samples(value.after, 11, tick + 1, tick + 660);
  check(Array.isArray(value.track) && value.track.length <= 210, "invalid track");
  let previous = tick - 5641;
  for (const row of value.track) {
    // tick, X/Y/Z in centimetres, heading in milliradians, life number
    check(Array.isArray(row) && row.length === 6, "invalid point");
    check(whole(row[0]) > previous && row[0] <= tick + 660, "invalid point time");
    previous = row[0];
    for (const n of row.slice(1, 4)) check(Number.isSafeInteger(n) && Math.abs(n) <= 100000000);
    check(Number.isSafeInteger(row[4]) && Math.abs(row[4]) <= 6284);
    whole(row[5]);
  }
  return value;
}

export function submit(db, now, auth, data) {
  exact(data, ["payload", "signature"]);
  const { payload, signature } = data;
  check(typeof payload === "string" && Buffer.byteLength(payload) <= 30000, "oversize clip", 413);
  const grant = db.prepare("SELECT scope FROM trust_roles WHERE principal=? AND role='server'").get(auth.id);
  check(grant, "server enrollment required", 403);
  check(typeof signature === "string" && /^[a-zA-Z0-9+/]{86}==$/.test(signature), "invalid evidence signature");
  const publicKey = createPublicKey({ key: Buffer.from(auth.publicKey, "base64"), format: "der", type: "spki" });
  check(verify(null, Buffer.from("BFE/review/1\n" + payload), publicKey, Buffer.from(signature, "base64")),
    "invalid evidence signature", 403);
  const e = validate(payload, now);
  check(e.server === auth.id && grant.scope === e.network,
    "wrong server or network", 403);
  const existing = db.prepare("SELECT id,payload FROM evidence WHERE server=? AND token=?").get(auth.id, e.token);
  if (existing) {
    check(existing.payload === payload, "changed evidence", 409);
    return { id: existing.id };
  }
  check(db.prepare("SELECT COUNT(*) n FROM evidence").get().n < 10000, "review capacity", 503);
  check(db.prepare("SELECT COUNT(*) n FROM evidence WHERE server=? AND received>=?")
    .get(auth.id, now - DAY).n < 200, "daily review limit", 429);
  const id = reference();
  db.prepare(`INSERT INTO evidence(id,scope,server,token,created,received,target,category,game,map,tick,payload,signature,publicKey)
    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(id, e.network, auth.id, e.token, e.created * 1000, now, e.target,
      e.reason, e.game, e.map, e.tick, payload, signature, auth.publicKey);
  log(db, now, auth.id, e.network, "report", e.target, id);
  return { id };
}
