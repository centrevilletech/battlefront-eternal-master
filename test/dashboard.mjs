// Optional end-to-end browser fixture. Run with Playwright and Chromium
// installed. All grants and reports exist only in this test's in-memory DB.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { randomBytes, sign } from "node:crypto";
import { identity, keyId, signedHeaders } from "../src/auth.js";
import { createMaster } from "../src/server.js";
import { setRole } from "../src/moderation/store.js";
const { chromium } = createRequire(import.meta.url)("playwright");

test("moderator device enrollment, signed evidence, appeal, review, locking and revocation", async (t) => {
  const app = createMaster({ signingKey: identity().privateKey });
  await new Promise((r) => app.server.listen(0, "127.0.0.1", r));
  t.after(() => app.close());
  const base = "http://127.0.0.1:" + app.server.address().port;
  const browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH });
  t.after(() => browser.close());
  const page = await browser.newPage({ viewport: { width: 1300, height: 860 } });
  page.setDefaultTimeout(6000);
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("console", (e) => { if (e.type() === "error" && !e.text().includes("403")) errors.push(e.text()); });
  const click = (label) => page.getByRole("button", { name: label, exact: true }).click();
  const see = (text) => page.getByText(text, { exact: true }).first().waitFor();
  const form = async (text) => {
    await page.locator("dialog textarea").fill(text);
    await click("Confirm");
    await page.locator("dialog").waitFor({ state: "hidden" });
  };
  const post = async (path, value, keys) => {
    const body = JSON.stringify(value);
    const r = await fetch(base + path, { method: "POST", body,
      headers: { "x-bfe-notice": "2026-10-11", ...signedHeaders(keys, "POST", path, body) } });
    assert.equal(r.status, 200);
    return r.json();
  };
  await page.goto(base + "/moderation");
  await click("Check moderator access");
  await see("Moderator public ID");
  const id = await page.locator("#public").textContent();
  assert.match(id, /^[0-9a-f]{64}$/);
  setRole(app.db, Date.now(), id, "moderator", "blue", true);
  setRole(app.db, Date.now(), id, "moderator", "official", true);
  const server = identity(), target = identity();
  setRole(app.db, Date.now(), keyId(server.publicKey), "server", "blue", true);
  const payload = JSON.stringify({
    v: 1, server: keyId(server.publicKey), network: "blue", token: randomBytes(32).toString("hex"),
    target: keyId(target.publicKey), reason: "aim", tick: 240, created: Math.floor(Date.now() / 1000),
    map: "nab2", game: "swbf1", before: [], after: [],
    track: Array.from({ length: 50 }, (_, i) => [12 * i, i * 25, 0, i * 10, i * 65, 1]),
  });
  const signature = sign(null, Buffer.from("BFE/review/1\n" + payload), server.privateKey).toString("base64");
  await post("/v1/moderation/reports", { payload, signature }, server);
  // The key survives a reload, and the page never asks for a private key.
  await page.reload();
  await click("Check moderator access");
  await see("Server signature verified");
  await click("Play");
  await click("Pause");
  await click("Report tick");
  assert.equal(await page.locator("input[type=range]").inputValue(), "240");
  await click("Refer to official review");
  await form("Check signed evidence.");
  await see("Referred");
  await click("Suspend player");
  await page.getByLabel("Duration in hours", { exact: false }).fill("8");
  await form("Operator reviewed match.");
  await see("No records");
  const account = (action) => post("/v1/moderation/account", action, target);
  const [ban] = (await account({ action: "status" })).bans;
  assert.equal(ban.scope, "blue");
  await account({ action: "appeal", sanction: ban.id, message: "Player text <strong>raw</strong>" });
  await click("Appeals");
  await see("Player text <strong>raw</strong>");
  assert.equal(await page.locator("#detail dd strong").count(), 0);
  await click("Check related clip");
  await see("Verified server signature · nab2");
  await click("Accept appeal");
  await form("Corrected.");
  await see("No records");
  assert.deepEqual((await account({ action: "status" })).bans, []);
  await account({ action: "apply", agreement: "profile-1" });
  await page.locator("#network").selectOption("official");
  await see("Server signature verified");
  await page.setViewportSize({ width: 360, height: 754 });
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
  await click("Accounts");
  await click("Verify");
  await form("Verified outside the game.");
  await see("Account · verified");
  assert.equal((await account({ action: "status" })).account.status, "verified");
  await click("Audit log");
  await see("account-verified");
  await click("Lock view");
  assert.equal(await page.locator("#detail").textContent(), "");
  await click("Check moderator access");
  await see("No records");
  setRole(app.db, Date.now(), id, "moderator", "blue", false);
  await click("Refresh");
  await see("Access changed. Check your moderator grants again.");
  assert.equal(await page.locator("#rows").textContent(), "");
  assert.deepEqual(errors, []);
});
