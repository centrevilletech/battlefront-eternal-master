import { check, exact, key, log, member, ref, scope, text, whole } from "./store.js";
import { activeFor, issue, lift } from "./policy.js";
import { verifyAccount } from "./account.js";

const PAGE = 20;
// Only the originating network and, upon escalation, official reviewers
// can read a report. Each has its own resolution.
const visible = "(scope=?1 OR (?1='official' AND escalated IS NOT NULL))";
const resolution = "(CASE WHEN scope=?1 THEN resolution ELSE officialResolution END)";

function find(db, network, id) {
  const row = db.prepare("SELECT *, " + resolution + " AS outcome FROM evidence WHERE " + visible + " AND id=?2")
    .get({ 1: network, 2: ref(id) });
  check(row, "case unavailable", 404);
  return row;
}

function queue(db, network, data) {
  exact(data, ["action", "network", "view", "page"]);
  const start = PAGE * whole(data.page, 50000);
  let sql;
  switch (data.view) {
    case "reports":
    case "history":
      sql = `SELECT id,scope,created,server,target,category,game,map,tick,escalated,` + resolution +
        " AS outcome FROM evidence WHERE " + visible + " AND " + resolution +
        (data.view === "reports" ? " IS NULL" : " IS NOT NULL") + " ORDER BY created DESC,id";
      break;
    case "appeals":
      sql = `SELECT a.id,a.player,a.sanction,a.message,a.created,s.category,s.target,s.expires,s.evidence
        FROM appeals a JOIN sanctions s ON s.id=a.sanction WHERE s.scope=?1 AND a.resolved IS NULL
        ORDER BY a.created,a.id`;
      break;
    case "bans":
      sql = `SELECT id,target,category,issued,expires,evidence,actor FROM sanctions WHERE scope=?1
        AND revoked IS NULL ORDER BY expires DESC,id`;
      break;
    case "audit":
      sql = "SELECT * FROM trust_log WHERE scope=?1 ORDER BY seq DESC";
      break;
    case "accounts":
      check(network === "official", "official role required", 403);
      sql = `SELECT a.id,a.created,a.status,a.verified,a.changed,GROUP_CONCAT(p.player) AS profiles
        FROM accounts a JOIN profiles p ON p.account=a.id WHERE ?1='official'
        GROUP BY a.id ORDER BY (a.status='pending') DESC,a.changed DESC,a.id`;
      break;
    default:
      check(false, "unknown queue");
  }
  const rows = db.prepare(sql + " LIMIT ?2 OFFSET ?3").all({ 1: network, 2: PAGE + 1, 3: start });
  return { rows: rows.slice(0, PAGE), more: rows.length > PAGE };
}

function resolve(db, now, actor, network, row, verdict, note) {
  check(!row.outcome, "case already resolved", 409);
  check(["dismissed", "reviewed", "inconclusive", "sanctioned"].includes(verdict));
  const field = network === row.scope ? "resolution" : "officialResolution";
  db.prepare("UPDATE evidence SET " + field + "=? WHERE id=?").run(verdict, row.id);
  log(db, now, actor, network, verdict, row.target, row.id, text(note));
}

export const isRead = (action) => ["access", "queue", "detail"].includes(action);
export function review(db, now, actor, data) {
  if (data.action === "access") {
    exact(data, ["action"]);
    const scopes = db.prepare("SELECT scope FROM trust_roles WHERE principal=? AND role='moderator' ORDER BY scope")
      .all(actor).map(({ scope }) => scope);
    return { actor, scopes };
  }
  const network = scope(data.network);
  check(member(db, actor, "moderator", network), "moderator role required", 403);
  switch (data.action) {
    case "queue":
      return queue(db, network, data);
    case "detail": {
      exact(data, ["action", "network", "id"]);
      const row = find(db, network, data.id);
      // Never expose private official actions to the referring network.
      const { id, scope, server, payload, signature, publicKey, outcome, escalated } = row;
      return { id, scope, server, payload, signature, publicKey, outcome, escalated,
        active: activeFor(db, now, row.target, network).map(({ id, expires, category }) => ({ id, expires, category })) };
    }
    case "resolve": {
      exact(data, ["action", "network", "id", "verdict", "note"]);
      check(data.verdict !== "sanctioned", "use ban to issue a decision");
      resolve(db, now, actor, network, find(db, network, data.id), data.verdict, data.note);
      break;
    }
    case "escalate": {
      exact(data, ["action", "network", "id", "note"]);
      const row = find(db, network, data.id);
      check(row.scope === network && network !== "official" && !row.escalated, "case already official", 409);
      db.prepare("UPDATE evidence SET escalated=? WHERE id=?").run(now, row.id);
      log(db, now, actor, network, "escalate", row.target, row.id, text(data.note));
      log(db, now, actor, "official", "referral", row.target, row.id, text(data.note));
      break;
    }
    case "ban": {
      exact(data, ["action", "network", "id", "target", "hours", "category", "note"]);
      const target = key(data.target);
      const row = data.id === null ? null : find(db, network, data.id);
      check(!row || (row.target === target && !row.outcome), "target or case changed", 409);
      check(whole(data.hours, 8760) > 0);
      const decision = issue(db, now, actor, network, target, data.hours, data.category, text(data.note), data.id);
      if (row) resolve(db, now, actor, network, row, "sanctioned", data.note);
      return decision;
    }
    case "unban":
      exact(data, ["action", "network", "id", "note"]);
      lift(db, now, actor, network, ref(data.id), text(data.note));
      break;
    case "appeal": {
      exact(data, ["action", "network", "id", "decision", "reply"]);
      const row = db.prepare(`SELECT a.sanction,s.target FROM appeals a JOIN sanctions s ON a.sanction=s.id
        WHERE a.id=? AND s.scope=? AND a.resolved IS NULL`).get(ref(data.id), network);
      check(row, "appeal unavailable", 404);
      check(["accepted", "denied"].includes(data.decision));
      const reply = text(data.reply);
      db.prepare("UPDATE appeals SET decision=?,reply=?,resolved=? WHERE id=?").run(data.decision, reply, now, data.id);
      if (data.decision === "accepted") lift(db, now, actor, network, row.sanction, "Appeal accepted");
      log(db, now, actor, network, "appeal-" + data.decision, row.target, row.sanction, reply);
      break;
    }
    case "verify":
      return verifyAccount(db, now, actor, data);
    default:
      check(false, "unknown review action");
  }
  return { ok: true };
}
