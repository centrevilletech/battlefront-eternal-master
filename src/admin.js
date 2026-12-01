// Host-only moderation. This command never opens an HTTP administration port.
import { DatabaseSync } from "node:sqlite";
import { resolve } from "node:path";
const db = new DatabaseSync(
  resolve(process.env.DATA_DIR ?? "data", "master.sqlite"),
);
// The same table the service creates, so sponsoring works before its first start.
db.exec(
  "CREATE TABLE IF NOT EXISTS sponsors(server TEXT PRIMARY KEY, logo TEXT, note TEXT NOT NULL DEFAULT '', created INTEGER NOT NULL);",
);
const [command, id, ...rest] = process.argv.slice(2);
try {
  if (command === "reports")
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
    db.prepare(
      "INSERT OR REPLACE INTO bans(player,reason,expires) VALUES(?,?,?)",
    ).run(id, reason, Date.now() + hours * 3600000);
    console.log("Ban updated.");
  } else if (command === "unban") {
    if (!/^[a-f0-9]{64}$/.test(id)) throw Error("invalid player key ID");
    db.prepare("DELETE FROM bans WHERE player=?").run(id);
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
  } else
    throw Error(
      "Commands: reports | ban KEY_ID HOURS REASON | unban KEY_ID | sponsors | sponsor SERVER_ID [--logo SHA256] [NOTE] | unsponsor SERVER_ID",
    );
} finally {
  db.close();
}
