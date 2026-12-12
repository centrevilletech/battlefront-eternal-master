import { digest, el, hex, player, verify } from "./clip.js";

const $ = (id) => document.getElementById(id);
const enc = new TextEncoder();
const base64 = (buffer) => btoa(String.fromCharCode(...new Uint8Array(buffer)));
const when = (time) => time ? new Date(time).toLocaleString() : "—";
const short = (value) => value.length > 24 ? value.slice(0, 12) + "…" + value.slice(-6) : value;
const queues = {
  reports: "Open reports", appeals: "Appeals", bans: "Decisions",
  accounts: "Accounts", history: "Closed reports", audit: "Audit log",
};
const names = { aim: "Aim", vision: "Visibility", abuse: "Abuse", other: "Other" };
const status = (message = "") => { $("status").textContent = message; };
const scope = () => $("network").value;
let keys, notice, view, page, revision = 0, selected = 0, idle, saving = false;

async function deviceKey() {
  if (!window.isSecureContext || !crypto.subtle || !window.indexedDB) {
    throw new Error("Use HTTPS and a browser with IndexedDB and Ed25519 support.");
  }
  const db = await new Promise((resolve, reject) => {
    const open = indexedDB.open("bfe-moderation", 1);
    open.onupgradeneeded = () => open.result.createObjectStore("device");
    open.onsuccess = () => resolve(open.result);
    open.onerror = () => reject(open.error);
  });
  try {
    const read = () => new Promise((resolve, reject) => {
      const query = db.transaction("device").objectStore("device").get("signing");
      query.onsuccess = () => resolve(query.result);
      query.onerror = () => reject(query.error);
    });
    let pair = await read();
    if (!pair) {
      const candidate = await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
      // Concurrent tabs share the winner. Never overwrite an enrolled key.
      await new Promise((resolve, reject) => {
        const tx = db.transaction("device", "readwrite");
        tx.oncomplete = () => resolve();
        tx.onabort = () => tx.error?.name === "ConstraintError" ? resolve() : reject(tx.error);
        tx.objectStore("device").add(candidate, "signing");
      });
      pair = await read();
    }
    if (!pair || pair.privateKey.extractable) throw new Error("Private key storage is unavailable.");
    const publicKey = base64(await crypto.subtle.exportKey("spki", pair.publicKey));
    return { publicKey, id: await digest(publicKey), signer: pair.privateKey };
  } finally {
    db.close();
  }
}

async function api(request) {
  const path = "/v1/moderation/review", body = JSON.stringify(request), session = keys;
  const time = Math.floor(Date.now() / 1000).toString(), nonce = hex(crypto.getRandomValues(new Uint8Array(16)));
  const message = ["POST", path, time, nonce, await digest(body)].join("\n");
  const proof = await crypto.subtle.sign("Ed25519", session.signer, enc.encode(message));
  if (keys !== session) throw new Error("View locked.");
  const response = await fetch(path, {
    method: "POST", credentials: "omit", redirect: "error", cache: "no-store", body,
    signal: AbortSignal.timeout(15000),
    headers: {
      "content-type": "application/json", "x-bfe-notice": notice, "x-bfe-key": session.publicKey,
      "x-bfe-signature": base64(proof), "x-bfe-time": time, "x-bfe-nonce": nonce,
    },
  });
  if (keys !== session) throw new Error("View locked.");
  if (response.status === 403) {
    lock("Access changed. Check your moderator grants again.");
    throw new Error("Access denied.");
  }
  const result = await response.json();
  if (!response.ok) throw new Error(result.error || "Request failed.");
  return result;
}

function lock(message) {
  clearTimeout(idle);
  keys = undefined;
  revision++;
  selected++;
  $("decision").close();
  $("fields").replaceChildren();
  $("confirm").onsubmit = null;
  for (const key of ["detail", "rows", "tabs", "network", "actor", "public", "effect", "problem"]) $(key).replaceChildren();
  $("workspace").hidden = $("controls").hidden = $("registration").hidden = true;
  $("start").hidden = false;
  $("open").disabled = false;
  status(message);
}
function activity() {
  if (!keys) return;
  clearTimeout(idle);
  idle = setTimeout(() => lock("View locked after 10 minutes without activity."), 600000);
}
for (const event of ["pointerdown", "keydown"]) document.addEventListener(event, activity);
window.addEventListener("pagehide", () => lock());
$("lock").onclick = () => lock();
$("copy").onclick = async () => {
  try { await navigator.clipboard.writeText($("public").textContent); status("Public ID copied."); }
  catch { status("Select the public ID above to copy it."); }
};
$("open").onclick = async () => {
  $("open").disabled = true;
  status("Checking this browser’s signing key…");
  try {
    keys = await deviceKey();
    activity();
    const info = await (await fetch("/v1/info", { redirect: "error", credentials: "omit" })).json();
    notice = info.noticeVersion;
    const { scopes, actor } = await api({ action: "access" });
    if (actor !== keys.id) throw new Error("Wrong moderator identity.");
    if (!scopes.length) {
      $("public").textContent = keys.id;
      $("registration").hidden = false;
      status("This public ID has no moderator grants.");
      return;
    }
    $("network").replaceChildren(...scopes.map((s) => new Option(s === "official" ? "Official · global" : s, s)));
    $("actor").textContent = "Signed in as " + short(actor);
    $("actor").title = actor;
    $("start").hidden = true;
    $("controls").hidden = $("workspace").hidden = false;
    await refresh("reports", 0);
  } catch (error) { status(error.message); }
  finally { $("open").disabled = false; }
};

function button(label, click, style = "") {
  const b = el("button", label, style);
  b.type = "button";
  b.onclick = click;
  return b;
}
function facts(host, entries) {
  const dl = el("dl");
  for (const [name, value] of entries) {
    if (value == null) continue;
    const mono = typeof value === "string" && /^[a-f0-9]{32,64}$/.test(value);
    dl.append(el("dt", name), el("dd", value, mono ? "mono" : ""));
  }
  host.append(dl);
}
function drawTabs() {
  $("context").textContent = scope() === "official" ? "Official · Project-wide decisions" : "Network · " + scope();
  $("heading").textContent = queues[view];
  $("new").hidden = view !== "bans";
  $("tabs").replaceChildren();
  for (const [name, label] of Object.entries(queues)) {
    if (name === "accounts" && scope() !== "official") continue;
    const tab = button(label, () => refresh(name, 0));
    if (view === name) tab.setAttribute("aria-current", "page");
    $("tabs").append(tab);
  }
}

function summary(item) {
  switch (view) {
    case "accounts": return [item.status, short(item.profiles.split(",")[0]), when(item.created)];
    case "appeals": return ["Appeal · " + names[item.category], short(item.target), when(item.created)];
    case "bans": return [item.expires > Date.now() ? "Active · " + names[item.category] : "Expired · " + names[item.category],
      short(item.target), when(item.issued)];
    case "audit": return ["#" + item.seq + " · " + item.action, short(item.subject), when(item.happened)];
    default: return [names[item.category] + " · " + item.map, item.game.toUpperCase() + " · " + item.scope, when(item.created)];
  }
}
async function refresh(next = view, index = page, message = "") {
  const generation = ++revision;
  selected++;
  view = next;
  page = index;
  drawTabs();
  status(message);
  $("rows").replaceChildren();
  $("detail").replaceChildren(el("p", "Checking the review queue…"));
  $("previous").disabled = $("next").disabled = true;
  $("page").textContent = "Page " + (page + 1);
  try {
    const result = await api({ action: "queue", network: scope(), view, page });
    if (generation !== revision) return;
    if (!result.rows.length && page > 0) return refresh(view, page - 1, message);
    $("previous").disabled = !page;
    $("next").disabled = !result.more;
    if (!result.rows.length) {
      $("detail").replaceChildren(el("h2", "No records"), el("p", "This queue is empty for the current scope."));
      return;
    }
    for (const item of result.rows) {
      const [title, desc, date] = summary(item);
      const entry = button("", () => details(item, entry, true), "record");
      entry.append(el("strong", title), el("span", desc), el("span", date));
      $("rows").append(entry);
    }
    await details(result.rows[0], $("rows").firstChild, false);
  } catch (error) {
    if (generation !== revision) return;
    $("detail").replaceChildren(el("h2", "Queue unavailable"), el("p", error.message));
  }
}
$("network").onchange = () => refresh("reports", 0);
$("refresh").onclick = () => refresh();
$("previous").onclick = () => refresh(view, page - 1);
$("next").onclick = () => refresh(view, page + 1);
$("new").onclick = () => sanction(null);
$("cancel").onclick = () => $("decision").close();
$("decision").oncancel = (event) => { if (saving) event.preventDefault(); };


// Every change names the affected scope, requires an explicit confirmation and
// carries a private audit note or a reply for the player.
function decide(title, effect, fields, body, risk = false) {
  const dialog = $("decision"), network = scope(), snapshot = revision;
  $("boundary").textContent = network === "official" ? "Official · global scope" : "Network · " + network;
  $("title").textContent = title;
  $("effect").textContent = effect;
  $("problem").textContent = "";
  $("save").className = risk ? "primary danger" : "primary";
  $("fields").replaceChildren();
  for (const [key, label, attributes] of fields) {
    const pos = el("label", label);
    let input;
    if (attributes.options) {
      input = el("select");
      for (const [value, name] of Object.entries(attributes.options)) input.add(new Option(name, value));
      input.value = attributes.value;
    } else {
      input = el(attributes.rows ? "textarea" : "input");
      Object.assign(input, attributes);
    }
    input.name = key;
    input.required = true;
    pos.append(input);
    $("fields").append(pos);
  }
  $("confirm").onsubmit = async (event) => {
    event.preventDefault();
    if (saving || snapshot !== revision) return;
    const values = Object.fromEntries(new FormData(event.target));
    for (const key of Object.keys(values)) values[key] = values[key].trim();
    if (values.hours) values.hours = Number(values.hours);
    saving = $("save").disabled = $("cancel").disabled = true;
    try {
      const result = await api({ ...body, ...values, network });
      if (snapshot === revision) {
        dialog.close();
        await refresh(view, page, result.id ? "Decision recorded · " + result.id : "Decision recorded.");
      }
    } catch (error) {
      if (snapshot === revision) $("problem").textContent = error.message + " Refresh the queue before repeating an uncertain action.";
    } finally {
      saving = $("save").disabled = $("cancel").disabled = false;
    }
  };
  dialog.showModal();
}

const note = ["note", "Private reason for the audit log", { rows: 3, maxLength: 500 }];
function sanction(item) {
  const fields = [];
  if (!item) fields.push(["target", "Player public ID", { pattern: "[a-f0-9]{64}", maxLength: 64, spellcheck: false }]);
  fields.push(["category", "Public category", { options: names, value: item?.category || "other" }],
    ["hours", "Duration in hours (1 to 8760)", { type: "number", min: 1, max: 8760, step: 1 }], note);
  decide("Issue a suspension?", (item ? "Target " + item.target + ". " : "") +
    "The decision applies to all linked profiles on " +
    (scope() === "official" ? "all servers honoring official bans." : "servers enrolled in this network."),
    fields, { action: "ban", id: item?.id ?? null, ...(item ? { target: item.target } : {}) }, true);
}

async function report(container, item, seq) {
  const row = await api({ action: "detail", network: scope(), id: item.id });
  const clip = await verify(row);
  if (seq !== selected) return;
  if (clip.target !== item.target || clip.reason !== item.category || row.id !== item.id) {
    throw new Error("Case identity changed. Refresh and reopen it.");
  }
  const box = el("div");
  container.replaceChildren(box);
  box.append(el("p", "Server signature verified", "eyebrow"),
    el("h2", names[clip.reason] + " · " + clip.map),
    el("p", "The signature identifies the submitting server. Its operator controls the match and the recorded data."));
  facts(box, [
    ["Case", row.id], ["Source", row.scope + " · " + clip.game.toUpperCase()],
    ["Server", row.server], ["Target", clip.target], ["Report", when(clip.created * 1000) + " · tick " + clip.tick],
    ["Outcome", row.outcome], ["Referred", row.escalated ? when(row.escalated) : null],
    ...row.active.map((a) => ["Suspended", a.category + " until " + when(a.expires)]),
  ]);
  player(box, clip);
  const actions = el("div", undefined, "actions");
  if (!row.outcome) {
    actions.append(button("Close report", () => decide("Close this report?", "Record a finding without a new suspension.",
      [["verdict", "Finding", { options: { inconclusive: "Inconclusive", dismissed: "Dismissed", reviewed: "Reviewed" },
        value: "inconclusive" }], note], { action: "resolve", id: row.id })));
    if (!row.active.length) actions.append(button("Suspend player", () => sanction(item), "danger"));
  }
  if (!row.escalated && scope() !== "official") {
    actions.append(button("Refer to official review", () => decide("Refer this case?",
      "Official moderators will receive the signed clip, player public ID, server ID, network and your reason. Each scope decides separately.",
      [["note", "Reason shared with official reviewers", { rows: 3, maxLength: 500 }]], { action: "escalate", id: row.id })));
  }
  if (actions.childElementCount) box.append(actions);
}

function account(container, item, actions) {
  container.append(el("h2", "Account · " + item.status));
  facts(container, [["Account", item.id], ["Created", when(item.created)], ["Verified", when(item.verified)],
    ...item.profiles.split(",").map((p) => ["Profile", p])]);
  container.append(el("p", "Confirm the public ID through your community’s verification process. Never ask a player for a private key.", "notice"));
  for (const [next, title] of [["verified", "Verify"], ["declined", "Decline"], ["suspended", "Suspend verification"]]) {
    if (item.status === next || (next === "declined" && item.status !== "pending") ||
      (next === "suspended" && item.status !== "verified")) continue;
    actions.append(button(title, () => decide(title + " this account?",
      "This changes eligibility for verified servers across networks. Account " + item.id,
      [note], { action: "verify", status: next, account: item.id, expected: item.changed }, true),
      next === "verified" ? "primary" : "danger"));
  }
}

async function details(item, entry, focus) {
  const seq = ++selected, box = $("detail"), actions = el("div", undefined, "actions");
  for (const r of $("rows").children) r.removeAttribute("aria-current");
  entry.setAttribute("aria-current", "true");
  box.replaceChildren();
  if (focus) box.focus({ preventScroll: !matchMedia("(max-width:780px)").matches });
  if (view === "reports" || view === "history") {
    box.append(el("p", "Checking the signed clip…"));
    try { await report(box, item, seq); }
    catch (e) { if (seq === selected) box.replaceChildren(el("p", e.message, "notice")); }
    return;
  }
  if (view === "accounts") account(box, item, actions);
  if (view === "audit") {
    box.append(el("p", "Audit entry " + item.seq, "eyebrow"), el("h2", item.action));
    facts(box, [["Time", when(item.happened)], ["Actor", item.actor], ["Subject", item.subject],
      ["Reference", item.reference], ["Note", item.note || "—"]]);
  }
  if (view === "bans") {
    const current = item.expires > Date.now();
    box.append(el("h2", (current ? "Suspension" : "Expired suspension") + " · " + names[item.category]));
    facts(box, [["Decision", item.id], ["Target", item.target], ["Issuer", item.actor], ["Issued", when(item.issued)],
      ["Expires", when(item.expires)], ["Case", item.evidence]]);
    actions.append(button(current ? "Lift suspension" : "Correct decision", () => decide("Reverse this decision?",
      "This restores standing for this decision and accepts any open appeal. Other decisions still apply. Target " + item.target,
      [note], { action: "unban", id: item.id })));
  }
  if (view === "appeals") {
    box.append(el("h2", "Appeal · " + names[item.category]));
    facts(box, [["Decision", item.sanction], ["Target", item.target], ["Appellant", item.player], ["Expires", when(item.expires)],
      ["Case", item.evidence], ["Received", when(item.created)], ["Message", item.message]]);
    for (const accepted of [true, false]) {
      const title = accepted ? "Accept appeal" : "Deny appeal";
      actions.append(button(title, () => decide(title + "?", accepted ?
        "Lifts the suspension and restores standing for this decision." : "Leaves the decision in effect.",
        [["reply", "Reply visible to the player", { rows: 3, maxLength: 500 }]],
        { action: "appeal", id: item.id, decision: accepted ? "accepted" : "denied" }, true)));
    }
  }
  if (actions.childElementCount) box.append(actions);
  if (item.evidence) {
    const extra = el("div");
    const show = button("Check related clip", async () => {
      show.disabled = true;
      try {
        const data = await api({ action: "detail", network: scope(), id: item.evidence });
        const clip = await verify(data);
        if (seq !== selected || clip.target !== item.target) throw new Error("Target changed.");
        extra.replaceChildren(el("h3", "Verified server signature · " + clip.map));
        player(extra, clip);
      } catch (error) {
        extra.replaceChildren(el("p", "Clip expired or unavailable. " + error.message, "notice"));
      }
    });
    extra.append(show);
    box.append(extra);
  }
}
