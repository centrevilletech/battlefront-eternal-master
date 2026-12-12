// The directory never trusts a role, target identity or operator supplied in
// a request body to identify the caller. Membership comes from the host CLI.
import { randomBytes } from "node:crypto";

export const DAY = 86400000;
export const reference = () => randomBytes(16).toString("hex");
export const check = (condition, message = "invalid request", status = 400) => {
  if (!condition) throw Object.assign(new Error(message), { status });
};
export const exact = (data, keys) => {
  check(data && typeof data === "object" && !Array.isArray(data));
  check(Object.keys(data).length === keys.length && keys.every((k) => Object.hasOwn(data, k)), "unexpected fields");
};
export function key(id) {
  check(typeof id === "string" && /^[a-f0-9]{64}$/.test(id), "invalid key ID");
  return id;
}
export function ref(id) {
  check(typeof id === "string" && /^[a-f0-9]{32}$/.test(id), "invalid reference");
  return id;
}
export function scope(id) {
  check(typeof id === "string" && /^[a-z][a-z0-9-]{1,31}$/.test(id) && !["local", "global"].includes(id), "invalid network");
  return id;
}
export function text(value, max = 500) {
  check(typeof value === "string" && value.trim().length > 0 && value.length <= max &&
    !/[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/.test(value), "invalid text");
  return value.trim();
}
export function whole(value, cap = 0xffffffff) {
  check(Number.isSafeInteger(value) && value >= 0 && value <= cap, "invalid number");
  return value;
}
export function reason(code) {
  check(["aim", "vision", "abuse", "other"].includes(code), "invalid reason");
  return code;
}

export function transaction(db, fn) {
  db.exec("BEGIN IMMEDIATE");
  try {
    const value = fn();
    db.exec("COMMIT");
    return value;
  } catch (error) {
    db.exec("ROLLBACK");
    throw error;
  }
}

export function install(db) {
  db.exec("PRAGMA busy_timeout=1000");
  transaction(db, () => {
    db.exec(`
      CREATE TABLE IF NOT EXISTS bans(player TEXT PRIMARY KEY, reason TEXT NOT NULL, expires INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS trust_roles(
        principal TEXT NOT NULL, role TEXT NOT NULL, scope TEXT NOT NULL, created INTEGER NOT NULL,
        PRIMARY KEY(principal,role,scope));
      CREATE UNIQUE INDEX IF NOT EXISTS single_network ON trust_roles(principal) WHERE role='server';
      CREATE TABLE IF NOT EXISTS trust_log(
        seq INTEGER PRIMARY KEY AUTOINCREMENT, happened INTEGER NOT NULL, actor TEXT NOT NULL, scope TEXT NOT NULL,
        action TEXT NOT NULL, subject TEXT NOT NULL, reference TEXT, note TEXT NOT NULL);
      CREATE INDEX IF NOT EXISTS trust_log_by_scope ON trust_log(scope,seq);
      CREATE INDEX IF NOT EXISTS expiring_notes ON trust_log(happened) WHERE note<>'';
      CREATE TABLE IF NOT EXISTS trust_nonces(
        principal TEXT NOT NULL, nonce TEXT NOT NULL, expires INTEGER NOT NULL, PRIMARY KEY(principal,nonce));
      CREATE INDEX IF NOT EXISTS trust_nonce_expiry ON trust_nonces(expires);
      CREATE TABLE IF NOT EXISTS accounts(
        id TEXT PRIMARY KEY, created INTEGER NOT NULL, status TEXT NOT NULL, verified INTEGER, changed INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS profiles(
        player TEXT PRIMARY KEY, account TEXT NOT NULL REFERENCES accounts(id), linked INTEGER NOT NULL);
      CREATE INDEX IF NOT EXISTS by_account ON profiles(account);
      CREATE TABLE IF NOT EXISTS links(
        owner TEXT PRIMARY KEY, player TEXT NOT NULL, expires INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS sanctions(
        id TEXT PRIMARY KEY, scope TEXT NOT NULL, target TEXT NOT NULL, category TEXT NOT NULL,
        issued INTEGER NOT NULL, expires INTEGER NOT NULL, actor TEXT NOT NULL, revoked INTEGER, evidence TEXT);
      CREATE INDEX IF NOT EXISTS sanctions_scope ON sanctions(scope,expires);
      CREATE INDEX IF NOT EXISTS sanctions_target ON sanctions(target);
      CREATE TABLE IF NOT EXISTS appeals(
        id TEXT PRIMARY KEY, sanction TEXT NOT NULL UNIQUE REFERENCES sanctions(id), player TEXT NOT NULL,
        message TEXT NOT NULL, created INTEGER NOT NULL, decision TEXT, reply TEXT, resolved INTEGER);
      CREATE TABLE IF NOT EXISTS evidence(
        id TEXT PRIMARY KEY, scope TEXT NOT NULL, server TEXT NOT NULL, token TEXT NOT NULL,
        created INTEGER NOT NULL, received INTEGER NOT NULL, target TEXT NOT NULL, category TEXT NOT NULL, game TEXT NOT NULL,
        map TEXT NOT NULL, tick INTEGER NOT NULL, payload TEXT NOT NULL, signature TEXT NOT NULL,
        publicKey TEXT NOT NULL, resolution TEXT, escalated INTEGER, officialResolution TEXT,
        UNIQUE(server,token));
      CREATE INDEX IF NOT EXISTS evidence_scope ON evidence(scope,created);
      CREATE INDEX IF NOT EXISTS server_reports ON evidence(server,received);
      CREATE INDEX IF NOT EXISTS evidence_expiry ON evidence(created);
    `);
    // Upgrade ban rows written by the original CLI in place. A rollback can
    // still read the old table. Never publish an operator's private notes.
    // The previous CLI accepted fractional hours. SQLite can store the
    // resulting fractional millisecond as REAL even in an INTEGER column.
    // Preserve its full duration and keep rollback and feed expiries identical.
    db.exec("UPDATE bans SET expires=CAST(expires AS INTEGER)+1 WHERE typeof(expires)='real' AND expires>0");
    db.exec(`INSERT INTO sanctions(id,scope,target,category,issued,expires,actor)
      SELECT lower(hex(randomblob(16))), 'official', player, 'other', 0, expires, 'host' FROM bans
      WHERE length(player)=64 AND player NOT GLOB '*[^a-f0-9]*' AND expires>0 AND NOT EXISTS (SELECT 1 FROM sanctions WHERE scope='official' AND target=bans.player
        AND expires=bans.expires AND revoked IS NULL)`);
  });
}

export function log(db, time, actor, network, action, subject, id = null, note = "") {
  db.prepare("INSERT INTO trust_log(happened,actor,scope,action,subject,reference,note) VALUES(?,?,?,?,?,?,?)")
    .run(time, actor, network, action, subject, id, note);
}

export function member(db, id, role, network) {
  return !!db.prepare("SELECT 1 FROM trust_roles WHERE principal=? AND role=? AND scope=?").get(id, role, network);
}

// Callable only by the operator with direct access to the master's database.
export function setRole(db, now, id, role, network, grant) {
  key(id);
  scope(network);
  check(["server", "moderator"].includes(role));
  return transaction(db, () => {
    if (grant) {
      check(!db.prepare("SELECT 1 FROM trust_roles WHERE principal=? AND role<>?").get(id, role),
        "use separate keys for servers and moderators");
      check(!db.prepare("SELECT 1 FROM profiles WHERE player=?").get(id), "use a separate key for administration");
      if (role === "server") {
        check(!db.prepare("SELECT 1 FROM trust_roles WHERE principal=? AND scope<>?").get(id, network),
          "remove the server from its previous network first");
      }
      db.prepare("INSERT OR IGNORE INTO trust_roles VALUES(?,?,?,?)").run(id, role, network, now);
    } else {
      check(db.prepare("DELETE FROM trust_roles WHERE principal=? AND role=? AND scope=?")
        .run(id, role, network).changes === 1, "no such grant");
    }
    log(db, now, "host", network, (grant ? "grant-" : "remove-") + role, id);
  });
}

// The signed HTTP layer also has a short process-local nonce cache. Retain
// mutation nonces across restarts for the entire signed request time window.
export function write(db, now, actor, nonce, action) {
  return transaction(db, () => {
    check(db.prepare("INSERT OR IGNORE INTO trust_nonces VALUES(?,?,?)")
      .run(actor, nonce, now + 125000).changes === 1, "request already used", 409);
    return action();
  });
}

export function prune(db, now) {
  db.prepare("DELETE FROM trust_nonces WHERE expires<=?").run(now);
  db.prepare("DELETE FROM links WHERE expires<=?").run(now);
  db.prepare("DELETE FROM evidence WHERE created<?").run(now - 30 * DAY);
  db.prepare("DELETE FROM appeals WHERE COALESCE(resolved,created)<?").run(now - 30 * DAY);
  // Keep decision metadata, without free text, for accountability.
  db.prepare("UPDATE trust_log SET note='' WHERE happened<? AND note<>''").run(now - 30 * DAY);
}
