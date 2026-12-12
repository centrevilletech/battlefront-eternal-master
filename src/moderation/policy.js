import { createHash, sign } from "node:crypto";
import { DAY, check, exact, key, log, member, reason, reference, scope, text, whole } from "./store.js";

export const accountOf = (db, player) => db.prepare(
  "SELECT a.* FROM profiles p JOIN accounts a ON a.id=p.account WHERE p.player=?").get(player);

const samePerson = `(s.target=? OR s.target IN
  (SELECT player FROM profiles WHERE account=(SELECT account FROM profiles WHERE player=?)))`;
export function activeFor(db, now, player, network = null) {
  return db.prepare(`SELECT s.id,s.scope,s.category,s.issued,s.expires,s.target,s.actor,
    a.decision AS appeal,a.reply FROM sanctions s LEFT JOIN appeals a ON a.sanction=s.id
    WHERE s.revoked IS NULL AND s.expires>? AND ` + samePerson +
    " AND (? IS NULL OR s.scope=?) ORDER BY s.issued DESC").all(now, player, player, network, network);
}

export function issue(db, now, actor, network, target, hours, category, note, evidence = null) {
  key(target);
  scope(network);
  check(Number.isFinite(hours) && hours > 0 && hours <= 8760 && hours * 3600000 >= 1, "duration must be positive and at most one year");
  const id = reference(), expires = now + Math.ceil(hours * 3600000);
  check(actor !== target, "cannot moderate yourself", 403);
  check(!activeFor(db, now, target, network).length, "an active ban already covers this profile", 409);
  db.prepare("INSERT INTO sanctions(id,scope,target,category,issued,expires,actor,evidence) VALUES(?,?,?,?,?,?,?,?)")
    .run(id, network, target, reason(category), now, expires, actor, evidence);
  if (network === "official") {
    db.prepare("INSERT OR REPLACE INTO bans(player,reason,expires) VALUES(?,?,?)").run(target, category, expires);
  }
  // A decision which would exceed the transport's verified feed must roll back.
  banList(db, network, now);
  log(db, now, actor, network, "ban", target, id, text(note, 1000));
  return { id, expires };
}

export function lift(db, now, actor, network, id, note) {
  const row = db.prepare("SELECT target, expires FROM sanctions WHERE id=? AND scope=? AND revoked IS NULL")
    .get(id, network);
  check(row, "no such ban", 404);
  db.prepare("UPDATE sanctions SET revoked=? WHERE id=?").run(now, id);
  if (network === "official") {
    db.prepare("DELETE FROM bans WHERE player=? AND expires=?").run(row.target, row.expires);
  }
  db.prepare("UPDATE appeals SET decision='accepted', resolved=?, reply='Ban lifted' WHERE sanction=? AND resolved IS NULL")
    .run(now, id);
  log(db, now, actor, network, "unban", row.target, id, text(note));
}

// Expand a sanction across all verified links, including links added later.
// Public entries carry only a category. Private evidence never enters this query.
export function banList(db, network, now) {
  const rows = db.prepare(`SELECT COALESCE(k.player,s.target) AS player,s.category AS reason,s.expires
    FROM sanctions s LEFT JOIN profiles p ON p.player=s.target LEFT JOIN profiles k ON k.account=p.account
    WHERE s.scope=? AND s.revoked IS NULL AND s.expires>? ORDER BY s.expires DESC,s.id LIMIT 7801`)
    .all(network, now);
  // Reserve room for all 10,000 64-hex eligibility entries in a scoped feed.
  check(rows.length <= (network === "official" ? 7800 : 2700), "ban feed capacity reached", 503);
  const ids = new Set();
  return rows.filter(({ player }) => !ids.has(player) && ids.add(player));
}

export function rulesFor(value) {
  exact(value, ["verifiedOnly", "minimumAccountDays", "minimumStandingDays", "honorGlobalBans"]);
  check(typeof value.verifiedOnly === "boolean" && typeof value.honorGlobalBans === "boolean");
  whole(value.minimumAccountDays, 3650);
  whole(value.minimumStandingDays, 3650);
  check(value.verifiedOnly || (!value.minimumAccountDays && !value.minimumStandingDays), "age rules require verified play");
  return value;
}

// Standing is time since verification or the last upheld sanction ended.
// Neither allegations nor statistics count. A successful appeal removes the
// decision from this calculation. Networks cannot affect each other's scores.
export function standing(db, now, account, network, honorGlobalBans) {
  if (account?.verified == null || account.status !== "verified") return 0;
  const last = db.prepare(`SELECT MAX(expires) AS last FROM sanctions
    WHERE revoked IS NULL AND target IN (SELECT player FROM profiles WHERE account=?)
    AND (scope=? OR (? AND scope='official'))`).get(account.id, network, Number(honorGlobalBans));
  return Math.max(0, Math.floor((now - Math.max(account.verified, last.last ?? 0)) / DAY));
}

// An enrolled server receives server-specific digests of eligible keys only.
// No linked profiles, account dates, verification notes or other networks.
function eligible(db, now, server, network, rules) {
  if (!rules.verifiedOnly) return [];
  const rows = db.prepare(`WITH last_sanction AS (
    SELECT p.account, MAX(s.expires) AS last FROM sanctions s JOIN profiles p ON p.player=s.target
    WHERE s.revoked IS NULL AND ((s.scope=? AND s.scope<>'official') OR (? AND s.scope='official')) GROUP BY p.account)
    SELECT p.player FROM accounts a JOIN profiles p ON a.id=p.account
    LEFT JOIN last_sanction l ON a.id=l.account
    WHERE a.status='verified' AND a.created<=? AND MAX(a.verified,COALESCE(l.last,0))<=?
    ORDER BY p.player LIMIT 10001`).all(network, Number(rules.honorGlobalBans),
      now - rules.minimumAccountDays * DAY, now - rules.minimumStandingDays * DAY);
  check(rows.length <= 10000, "verified membership capacity reached", 503);
  return rows.map(({ player }) => createHash("sha256")
    .update("BFE/eligible/1\n" + server + "\n" + player).digest("hex"));
}

export function signed(payload, signingKey, publicKey) {
  check(signingKey, "ban signing unavailable", 503);
  const bytes = Buffer.from(JSON.stringify(payload));
  check(bytes.length <= 1024 * 1024 - 512, "signed feed capacity reached", 503);
  return { payload, signature: sign(null, bytes, signingKey).toString("base64"), publicKey };
}

export function feed(db, now, server, data, signingKey, publicKey) {
  exact(data, ["network", "rules"]);
  const network = scope(data.network), rules = rulesFor(data.rules);
  const authorized = member(db, server, "server", network);
  // A signed removal replaces a previous grant immediately. Never disclose
  // data to a server that is merely listed in the public directory.
  const payload = {
    kind: "BFE/network/1", server, network, rules, member: authorized,
    issued: now, expires: now + 300000,
    revision: db.prepare("SELECT COALESCE(MAX(seq),0) AS n FROM trust_log").get().n,
    bans: authorized && network !== "official" ? banList(db, network, now) : [],
    eligible: authorized ? eligible(db, now, server, network, rules) : [],
  };
  return signed(payload, signingKey, publicKey);
}

// Disclose the operator's rules on directory rows only for the network that
// enrolled this server. This grant conveys no power to make decisions.
export function advertised(db, server, value) {
  if (value == null) return undefined;
  try {
    exact(value, ["network", "verifiedOnly", "minimumAccountDays", "minimumStandingDays", "shareReports"]);
    const { network, shareReports, ...rules } = value;
    if (typeof shareReports !== "boolean" || !member(db, server, "server", scope(network))) return undefined;
    rulesFor({ ...rules, honorGlobalBans: true });
    return { network, shareReports, ...rules };
  } catch (error) {
    if (error.status === 400) return undefined;
    throw error;
  }
}
