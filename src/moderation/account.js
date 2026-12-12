import { DAY, check, exact, key, log, ref, reference, text, whole } from "./store.js";
import { accountOf, activeFor, banList, standing } from "./policy.js";

const AGREEMENT = "profile-1";
const message = "This optional account links your game profile keys. Approved servers can check eligibility. Suspensions apply to every linked profile. The directory retains key links, enrollment dates and moderation decisions. Appeals and private review text are kept for 30 days.";

export const accountNotice = { version: AGREEMENT, message };

export function playerStatus(db, now, player) {
  const account = accountOf(db, player);
  const bans = activeFor(db, now, player).map(({ id, scope, category, issued, expires, appeal, reply }) =>
    ({ id, scope, category, issued, expires, appeal, reply }));
  const appeals = db.prepare(`SELECT a.sanction, s.scope, a.created, a.decision, a.reply
    FROM appeals a JOIN sanctions s ON s.id=a.sanction WHERE a.player=? ORDER BY a.created DESC LIMIT 20`)
    .all(player);
  return {
    player, bans, appeals, notice: accountNotice,
    account: account ? {
      status: account.status, created: account.created, verified: account.verified,
      ageDays: Math.max(0, Math.floor((now - account.created) / DAY)),
      officialStandingDays: standing(db, now, account, "official", true),
      profiles: db.prepare("SELECT player,linked FROM profiles WHERE account=? ORDER BY linked").all(account.id),
    } : null,
  };
}

function free(db, player) {
  check(!accountOf(db, player), "profile already linked", 409);
  check(!db.prepare("SELECT 1 FROM trust_roles WHERE principal=?").get(player), "a player key is required", 403);
}

function checkCapacity(db) {
  const n = db.prepare("SELECT COUNT(*) n FROM accounts a JOIN profiles p ON p.account=a.id WHERE a.status='verified'").get().n;
  check(n <= 10000, "verified membership capacity reached", 503);
}

export function playerAction(db, now, actor, data) {
  switch (data.action) {
    case "apply": {
      exact(data, ["action", "agreement"]);
      check(data.agreement === AGREEMENT, "accept the account notice first", 428);
      free(db, actor);
      check(!activeFor(db, now, actor, "official").length, "resolve your suspension first", 403);
      check(db.prepare("SELECT COUNT(*) AS n FROM accounts").get().n < 20000, "account queue is full", 503);
      const id = reference();
      db.prepare("INSERT INTO accounts VALUES(?,?,'pending',NULL,?)").run(id, now, now);
      db.prepare("INSERT INTO profiles VALUES(?,?,?)").run(actor, id, now);
      log(db, now, actor, "official", "apply", actor, id);
      break;
    }
    case "offer": {
      // The current key names one specific new public identity. No private
      // key, bearer link or transferable recovery code crosses the wire.
      exact(data, ["action", "player"]);
      const player = key(data.player);
      const account = accountOf(db, actor);
      check(account?.status === "verified", "verified account required", 403);
      free(db, player);
      check(!activeFor(db, now, actor, "official").length, "resolve your suspension first", 403);
      db.prepare("INSERT OR REPLACE INTO links VALUES(?,?,?)").run(actor, player, now + 600000);
      log(db, now, actor, "official", "offer-link", player, account.id);
      break;
    }
    case "link": {
      exact(data, ["action", "owner", "agreement"]);
      check(data.agreement === AGREEMENT, "accept the account notice first", 428);
      const owner = key(data.owner);
      free(db, actor);
      const account = accountOf(db, owner);
      check(account?.status === "verified" && db.prepare("DELETE FROM links WHERE owner=? AND player=? AND expires>?")
        .run(owner, actor, now).changes === 1, "no matching invitation", 403);
      check(db.prepare("SELECT COUNT(*) AS n FROM profiles WHERE account=?").get(account.id).n < 4,
        "account key limit reached", 409);
      check(!activeFor(db, now, owner, "official").length && !activeFor(db, now, actor, "official").length, "resolve suspensions before linking", 403);
      db.prepare("INSERT INTO profiles VALUES(?,?,?)").run(actor, account.id, now);
      db.prepare("UPDATE accounts SET changed=? WHERE id=?").run(Math.max(now, account.changed + 1), account.id);
      checkCapacity(db);
      // A linked key follows existing network decisions, within that scope only.
      for (const network of new Set(activeFor(db, now, actor).map((row) => row.scope))) banList(db, network, now);
      log(db, now, actor, "official", "link", owner, account.id);
      break;
    }
    case "appeal": {
      // A local profile can appeal without having to create an account.
      exact(data, ["action", "sanction", "message"]);
      const id = ref(data.sanction);
      const action = activeFor(db, now, actor).find((row) => row.id === id);
      check(action, "no matching active ban", 404);
      const result = db.prepare(`INSERT OR IGNORE INTO appeals(id,sanction,player,message,created)
        VALUES(?,?,?,?,?)`).run(reference(), id, actor, text(data.message, 1000), now);
      check(result.changes === 1, "an appeal has already been filed", 409);
      log(db, now, actor, action.scope, "appeal", actor, id);
      break;
    }
    default:
      check(false, "unknown account action");
  }
  return playerStatus(db, now, actor);
}

export function verifyAccount(db, now, actor, data) {
  exact(data, ["action", "network", "account", "expected", "status", "note"]);
  check(data.network === "official", "official role required", 403);
  const id = ref(data.account);
  const account = db.prepare("SELECT * FROM accounts WHERE id=?").get(id);
  check(account && account.changed === whole(data.expected, Number.MAX_SAFE_INTEGER), "account changed, refresh first", 409);
  check(["verified", "suspended", "declined"].includes(data.status) && account.status !== data.status &&
    (data.status !== "declined" || account.status === "pending"), "invalid account decision");
  const player = db.prepare("SELECT player FROM profiles WHERE account=? ORDER BY linked LIMIT 1").get(id).player;
  check(accountOf(db, actor)?.id !== id, "cannot verify your own account", 403);
  const verified = data.status === "verified" ? now : account.verified;
  db.prepare("UPDATE accounts SET status=?, verified=?, changed=? WHERE id=?")
    .run(data.status, verified, Math.max(account.changed + 1, now), id);
  if (data.status === "verified") checkCapacity(db);
  db.prepare("DELETE FROM links WHERE owner IN (SELECT player FROM profiles WHERE account=?)").run(id);
  log(db, now, actor, "official", "account-" + data.status, player, id, text(data.note));
  return { ok: true };
}
