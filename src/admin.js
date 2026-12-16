// Host-only moderation. This command never opens an HTTP administration port.
import { DatabaseSync } from "node:sqlite";
import { createConnection } from "node:net";
import { resolve } from "node:path";
import { install, setRole, transaction } from "./moderation/store.js";
import { activeFor, issue, lift } from "./moderation/policy.js";
const db = new DatabaseSync(
  resolve(process.env.DATA_DIR ?? "data", "master.sqlite"),
);
// The same table the service creates, so sponsoring works before its first start.
db.exec(
  "CREATE TABLE IF NOT EXISTS sponsors(server TEXT PRIMARY KEY, logo TEXT, note TEXT NOT NULL DEFAULT '', created INTEGER NOT NULL);",
);
const [command, id, ...rest] = process.argv.slice(2);
try {
  install(db);
  if (["grant", "revoke", "enroll-server", "remove-server"].includes(command)) {
    if (rest.length !== 1) throw Error("Expected NETWORK KEY_ID");
    setRole(db, Date.now(), rest[0], command.endsWith("-server") ? "server" : "moderator",
      id, command === "grant" || command === "enroll-server");
    console.log("Role updated.");
  } else if (command === "roles") {
    console.log(JSON.stringify(db.prepare("SELECT * FROM trust_roles ORDER BY scope,role").all(), null, 2));
  } else if (command === "reports")
    console.log(
      JSON.stringify(
        db
          .prepare("SELECT * FROM reports ORDER BY created DESC LIMIT 100")
          .all(),
        null,
        2,
      ),
    );
  else if (command === "ban") {
    if (!/^[a-f0-9]{64}$/.test(id)) throw Error("invalid player key ID");
    const hours = Number(rest.shift());
    const reason = rest.join(" ");
    if (
      !Number.isFinite(hours) ||
      hours <= 0 ||
      hours > 8760 ||
      !reason ||
      reason.length > 1000
    )
      throw Error("usage: ban KEY_ID HOURS REASON");
    const now = Date.now();
    transaction(db, () => {
      for (const old of activeFor(db, now, id, "official")) lift(db, now, "host", "official", old.id, "Replaced by host");
      issue(db, now, "host", "official", id, hours, "other", reason);
    });
    console.log("Ban updated.");
  } else if (command === "unban") {
    if (!/^[a-f0-9]{64}$/.test(id)) throw Error("invalid player key ID");
    const now = Date.now();
    transaction(db, () => {
      for (const old of activeFor(db, now, id, "official")) lift(db, now, "host", "official", old.id, "Removed by host");
    });
    console.log("Ban removed.");
  } else if (command === "sponsors")
    console.log(
      JSON.stringify(db.prepare("SELECT * FROM sponsors ORDER BY created").all(), null, 2),
    );
  else if (command === "sponsor") {
    // Marks a server sponsored: its logo shows in players' server browsers.
    // `--logo HASH` (the PNG's SHA-256, `sha256sum logo.png`) shows only that
    // logo; without it, whatever logo the server announces shows.
    if (!/^[a-f0-9]{64}$/.test(id)) throw Error("invalid server ID");
    let logo = null;
    if (rest[0] === "--logo") {
      rest.shift();
      logo = rest.shift();
      if (!/^[a-f0-9]{64}$/.test(logo ?? "")) throw Error("usage: sponsor SERVER_ID [--logo SHA256] [NOTE]");
    }
    const note = rest.join(" ");
    if (note.length > 200) throw Error("note too long");
    db.prepare(
      "INSERT OR REPLACE INTO sponsors(server,logo,note,created) VALUES(?,?,?,?)",
    ).run(id, logo, note, Date.now());
    console.log("Sponsor updated. Its logo shows from the server's next heartbeat (within 20 seconds).");
  } else if (command === "unsponsor") {
    if (!/^[a-f0-9]{64}$/.test(id)) throw Error("invalid server ID");
    db.prepare("DELETE FROM sponsors WHERE server=?").run(id);
    console.log("Sponsor removed. Its logo goes from the server's next heartbeat (within 20 seconds).");
  } else if (command === "servers") {
    // The servers listed right now with the address each one registers from, read from the
    // running master's memory over its local socket (owner only). Nothing of it is stored.
    const socket = process.env.ADMIN_SOCKET ?? resolve(process.env.DATA_DIR ?? "data", "admin.sock");
    const reply = await new Promise((done, failed) => {
      let text = "";
      createConnection(socket)
        .setEncoding("utf8")
        .on("data", (part) => (text += part))
        .on("end", () => done(text))
        .on("error", (error) => failed(Error(`No running master answers at ${socket} (${error.code ?? error.message}).`)));
    });
    console.log(JSON.stringify(JSON.parse(reply), null, 2));
  } else
    throw Error(
      "Commands: roles | grant/revoke/enroll-server/remove-server NETWORK KEY_ID | reports | ban KEY_ID HOURS REASON | unban KEY_ID | sponsors | sponsor SERVER_ID [--logo SHA256] [NOTE] | unsponsor SERVER_ID | servers",
    );
} finally {
  db.close();
}
