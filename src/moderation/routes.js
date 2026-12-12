import { readFileSync } from "node:fs";
import { check, exact, write } from "./store.js";
import { banList, feed, signed } from "./policy.js";
import { playerAction, playerStatus } from "./account.js";
import { submit } from "./evidence.js";
import { review, isRead } from "./review.js";

const assets = new Map([
  ["/moderation", ["index.html", "text/html"]],
  ["/moderation/", ["index.html", "text/html"]],
  ["/moderation/app.js", ["app.js", "text/javascript"]],
  ["/moderation/clip.js", ["clip.js", "text/javascript"]],
  ["/moderation/style.css", ["style.css", "text/css"]],
]);

export function dashboard(path, res) {
  if (!assets.has(path)) return false;
  const [filename, type] = assets.get(path);
  const bytes = readFileSync(new URL("../dashboard/" + filename, import.meta.url));
  res.writeHead(200, {
    "content-type": type + "; charset=utf-8", "cache-control": "no-store", "x-frame-options": "DENY",
    "content-security-policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
    "cross-origin-resource-policy": "same-origin", "referrer-policy": "no-referrer", "x-content-type-options": "nosniff",
  });
  res.end(bytes);
  return true;
}

export function globalBans(db, now, signingKey, publicKey) {
  const revision = db.prepare("SELECT COALESCE(MAX(seq),0) AS n FROM trust_log").get().n;
  return signed({ issued: now, expires: now + 300000, revision, bans: banList(db, "official", now) },
    signingKey, publicKey);
}

export function moderation({ db, now, ip, path, auth, nonce, limit, data, signingKey, publicKey }) {
  const actor = auth.id;
  const change = (fn) => write(db, now, actor, nonce, fn);
  switch (path) {
    case "/v1/moderation/feed":
      limit("feed:" + actor, 12);
      return feed(db, now, actor, data, signingKey, publicKey);
    case "/v1/moderation/reports":
      limit("evidence:" + actor, 24);
      return change(() => submit(db, now, auth, data));
    case "/v1/moderation/review": {
      const run = () => review(db, now, actor, data);
      if (isRead(data.action)) return run();
      limit("decide:" + actor, 30);
      return change(run);
    }
    case "/v1/moderation/account":
      if (data.action === "status") {
        exact(data, ["action"]);
        return playerStatus(db, now, actor);
      }
      limit("account:" + actor, 6);
      limit("account-ip:" + ip, 20);
      if (data.action === "apply") limit("apply-ip:" + ip, 3);
      return change(() => playerAction(db, now, actor, data));
    default:
      check(false, "not found", 404);
  }
}
