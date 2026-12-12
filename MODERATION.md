# Moderating an enrolled network

The directory authenticates public keys and publishes signed decisions. A
dedicated server runs the match and makes the final admission decision. A
TURN relay forwards the encrypted game connection. It may carry traffic for
many people. Never identify a player by the relay address.

## Choose the scope

| Scope | Who can act | Where a suspension applies |
| --- | --- | --- |
| Local | The operator in `bfeserver` | That server's `operator.sqlite`, including after a restart |
| Network | A moderator granted that network on this directory | Its enrolled game servers configured with that network |
| Official | A moderator granted `official`, or the directory host | Online servers using this directory and honoring its global feed |

A community server cannot give itself a badge, act on another server or
make a global decision. Enrolling a server allows it to read its policy
and send signed reports. A separate moderator grant is necessary to act.
Each server belongs to at most one network. A moderator can have more than
one scope. The special `official` scope can also enroll servers that send
their cases directly to official review. Their official ban enforcement
still follows `honorGlobalBans`.

The project does not require an account for ordinary public play. A player
ID proves possession of a key. It cannot establish who is at a keyboard.
An enrolled server controls its own evidence. Treat the signature as proof
of source. Check the facts independently, especially on an escalation.

## Set up the first moderator and server

Use the production HTTPS directory or a private test deployment. Keep
`DATA_DIR` persistent and restricted to the service user. It contains the
SQLite database and the directory signing key. Back both up before the
first upgrade, using a consistent SQLite backup including committed WAL
contents. Neither application startup nor a database migration grants roles.

1. Open `/moderation` on the directory from a private browser profile.
   Check access to create a separate Ed25519 signing key in that browser.
   Copy the public ID and verify it with the operator through a trusted
   channel. The signing key is stored as a non-extractable CryptoKey in
   IndexedDB. Anyone controlling the browser profile can use it.
2. Obtain the dedicated server's **public** ID from its startup message.
   Verify the operator and network name out of band. The server ID is the
   lowercase SHA-256 of the base64 SPKI string. Each installation needs
   its own identity. Never ask for `identity.json`, the browser's key or
   a player's identity file.
3. Run the host-only CLI in the master service directory with the service's
   `DATA_DIR` and OS user. In a container use the running master container,
   where the application is in `/app`. Substitute public IDs for the
   placeholders. Network IDs are 2 to 32 lowercase ASCII letters, digits
   or hyphens, begin with a letter and exclude `local` and `global`.

```sh
node src/admin.js roles
node src/admin.js grant blue MODERATOR_PUBLIC_ID
node src/admin.js enroll-server blue SERVER_PUBLIC_ID
```

4. Configure `moderationNetwork` as `"blue"` on that game server, accept
   its online notice and restart the game server. Check `network.networkBans`
   in operator status. Both `valid` and `member` should be true. Verify a
   second server independently before enrolling it with the same command.
5. Check access in the browser again. The scope selector shows exactly
   the grants belonging to this browser key. Use **Lock view** when
   finished. The view also locks after ten minutes of inactivity. Locking
   clears displayed data and leaves the device enrolled.

Grant `official` separately, only to the people authorized to moderate all
participating servers and verify accounts. Granting `blue` never includes
official powers.

```sh
node src/admin.js grant official OFFICIAL_REVIEWER_PUBLIC_ID
node src/admin.js revoke blue MODERATOR_PUBLIC_ID
node src/admin.js remove-server blue SERVER_PUBLIC_ID
```

On loss of a device, revoke all its grants immediately. The next request
checks the current roles. Clearing browser storage creates a new identity
at the next sign-in and leaves the old grant in the database until revoked.
A removed server loses report submission immediately. A subsequent feed
request returns a signed removal. A previously downloaded decision can
still be used until its expiry. Revocation cannot erase copies already
viewed by an authorized operator.

## Review a case

1. Pick the intended scope. **Open reports** contains signed clips from that
   network. Official reviewers also see cases explicitly referred to them.
   The dashboard verifies the detached signature and the hash of the
   source public key before rendering a clip.
2. Compare the public target ID, map, report tick, movement, gaps and server
   counters. The overhead view samples infantry at 5 Hz. The line ends
   between lives and across sample gaps. The arrow represents horizontal
   aim. It cannot reconstruct the player's screen, prove intent or show
   unseen opponents. The full native replay, if recorded, stays with the
   game operator. Request a local review of that recording if needed.
3. Close the report with a reason, refer it to official review or make a
   scoped suspension. A referral shares the clip and referral note.
   Resolution stays independent in each scope. An ordinary private report
   in `bfeserver` does not enter this service. Legacy `/v1/reports` remain a
   separate host-only inbox. No report, counter or referral automatically
   suspends a player.
4. **Decisions** can suspend a public ID directly or reverse an earlier
   decision. Enter a duration from 1 to 8760 whole hours. Only the category
   and expiry accompany the public key on a ban feed. Keep private notes
   factual and free of personal information. **Appeals** shows the player's
   signed request. An acceptance reverses that decision and restores the
   standing it affected. Other decisions continue. A reply is visible to
   the player. **Audit log** records who changed what and when.

The host commands `ban KEY_ID HOURS REASON` and `unban KEY_ID` still manage
official bans. Old rows migrate at startup. Old free-text reasons stay out
of the public feed. These commands and all dashboard changes enter the same
audit history. When recovering a backup, restore the signing key and
database together. A fresh service needs no granted moderator to continue
serving existing signed bans.

## Optional player accounts

Use **Accounts** in the official scope. Review a pending application's
public ID against the operator's membership process. Verification is a
human endorsement of a game profile. There is no external identity provider
or hardware fingerprint. Do not approve automatically based on age or score.
Suspending verification removes access to verified play on the next valid
update. This is separate from a global suspension.

The game client's `--account` commands use the same profile and directory
as multiplayer. Applying and accepting a link require the `profile-1`
notice. A verified key can offer a link to one specific unlinked key for
ten minutes. That key must sign its own acceptance. Up to four keys can
share one account. All linked keys inherit suspensions, including those
made before linking. Official suspensions block new links until resolved.
Keep profile keys private. Every linked key has authority to offer a link.

Account age starts on application. Good standing counts whole days since
verification or the most recent end of an upheld suspension in the
server's network and, when enabled, the official scope. Reports, statistics,
overturned decisions and other networks do not affect it. A local player
can appeal a network or official decision without applying for verification.
A local server ban remains a matter for that operator.

## Service contract and privacy

The existing signed HTTP request covers method, path, timestamp, nonce and
SHA-256 of the exact body. Mutation nonces survive a restart for 125 seconds.
Authenticated handlers derive the caller from the signing key. No browser
user, player or server can grant a role over HTTP.

| Endpoint | Data and authority |
| --- | --- |
| `GET /v1/bans` | Signed official feed with `issued`, `expires`, `revision` and `bans`. Times are Unix milliseconds. |
| `POST /v1/moderation/feed` | Signed `BFE/network/1` response bound to server ID, network and exact rules. Only enrolled servers receive decisions and eligible key digests. |
| `POST /v1/moderation/reports` | Enrolled server only. The second signature covers UTF-8 `BFE/review/1`, a newline and the exact JSON clip. The clip's `created` is Unix seconds. A repeated server and token with identical bytes returns the original case ID. |
| `POST /v1/moderation/review` | Current key's grants, scoped case queues, signed clip detail and audited moderator actions. |
| `POST /v1/moderation/account` | Signed profile status, applications, link offers and acceptance, and appeals for the caller's decisions. |

The master issues five-minute feeds. Servers normally refresh every two
minutes. The eligibility digest is SHA-256 of `BFE/eligible/1`, server ID
and player ID separated by newlines. It permits a local lookup without
sending join queries or distributing the account graph. Given a known
player ID, an enrolled operator can test eligibility. The digests do not
anonymize a player.

Shared reports carry a target ID, category, game, map, time, opaque token,
tick and bounded server samples. No reporter key, connection address, chat,
free text or replay filename is part of a clip. The service expires clips
and private notes after 30 days, and appeals 30 days after filing or
resolution. Account links, dates, grant changes, decision and audit metadata
remain for enforcement and accountability. Protect backups and set their
retention independently. The master database holds sensitive data.

Each clip is at most 30,000 bytes. The queue holds at most 10,000 clips
and accepts 200 per server per day. There are ceilings of 20,000 accounts
and 10,000 verified profile keys. A feed is bounded to 1 MiB, with room
for 7800 official or 2700 network entries. Capacity errors reject the
operation instead of publishing a truncated policy. Monitor capacity
before growing enrollment. The dashboard requires a current browser with
Web Crypto Ed25519 and IndexedDB. Serve it over HTTPS on the directory
origin without third-party scripts.

## Reproduce the checks

`npm ci && npm test` exercises the HTTP handlers, role boundaries, signed
responses, migration, retention, a generated invalid-input corpus and
the legacy directory and relay behavior. To run the separate browser test,
make Playwright and Chromium available to Node and run
`node --test test/dashboard.mjs`. Set `CHROMIUM_PATH` to use an existing
Chromium executable.

For the full two-server test, use a matching game checkout and run from
this master checkout. The fixture grants only synthetic test identities on
a temporary loopback master. Optionally set `BFE_CONTENT_DIR` to prepared
2004 content to verify actual infantry movement. Without content it checks
that the socket fixture never invents positions.

```sh
node test/dedicated.mjs cargo test --manifest-path /path/to/game/rust/Cargo.toml \
  --locked -p bfe-server --test server_tests -- --ignored --exact \
  moderation::two_dedicated_servers_enforce_a_signed_case_over_direct_and_relay
```
