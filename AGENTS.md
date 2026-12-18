# AGENTS.md

Notes for agents working on CrackAuth. User-facing documentation lives in `README.md`; keep it free of the
implementation detail below, and update both when behaviour changes.

## Layout

| Path | What |
|---|---|
| `common/` | Code shared by both sides: `AuthFrame` (HMAC frame), `NonceCache`, `Secrets` (secret lookup), `Usernames`. |
| `velocity/` | The Velocity plugin. Packages: `gate` (join gate, `/login`, sessions, renames), `mojang` (premium-name checks), `security` (hashing, invite tokens, rate limits, lockouts, address prefixes), `storage` (SQL store), `web` (built-in web server and API), `config` (settings, `config.yml`/`messages.yml` loading and upgrading), `command`. |
| `velocity/src/main/resources/` | Default `config.yml` and `messages.yml` (every key documented inline), and `superseded.yml` (message values shipped by earlier versions, used when upgrading). |
| `minecraft-common/` | Backend mod code shared by every loader and Minecraft version: `CrackAuthBackend` (locking, frames, timeout), `AuthPayload`, `Locks`, `LockedPackets` and the mixins (`crackauth.mixins.json`). Its tests run on every mod target. |
| `fabric/`, `forge/`, `neoforge/` | Each loader's glue: events and `crackauth:auth` networking wired to `CrackAuthBackend`, plus mod metadata. `<loader>/targets/<minecraft>/` are per-version Gradle projects using `<loader>/build.gradle.kts`. |
| `web/` | The website: React, Tailwind CSS and shadcn/ui, built with Vite. |

## Building and testing

Needs Java 25 and Node.js with npm. The Foojay resolver lets Gradle provision the JDK used by
NeoForge's asset tasks when it isn't already installed.

```bash
./gradlew build releaseArtifacts
```

- Jars land in `build/releases/`. The Velocity jar is the shadow jar.
- Mod targets are listed per loader in `gradle/mod-targets.json` (Fabric 26.1–26.4.1, Forge and NeoForge 26.3–26.4.1),
  read by `settings.gradle.kts` and by CI. Projects are named `<loader>-<minecraft>`.
- `-PreleaseBuildProjects=":forge-26.3"` (or `":velocity"`, or several separated by spaces) includes only those
  projects and necessary base projects. Group patch checks with their minor in CI. Only the minor's jar ships.
  For 26.4.1 check the 26.4 release jars against Fabric Loader 0.20.1 with Fabric API 0.169.5+26.4.1,
  Forge 68.0.0 and NeoForge 26.4.1.0-beta. Forge 67 and 68 both use data pack format 129.
- Minecraft 26.x is unobfuscated, so the shared mixins use official names with `remap = false` and need no refmap on
  any loader. Forge reads them from the jar manifest's `MixinConfigs`, NeoForge from `neoforge.mods.toml`, Fabric from
  `fabric.mod.json`.
- The Velocity build runs `npm ci` and `npm run build` in `web/` and puts `web/dist` into the jar's `web/` folder.
- Tests run on every target. The Fabric and NeoForge tests start Minecraft through the loader's JUnit support (Fabric
  Loader's, ModDevGradle's `unitTest`) and check that every mixin applied (`MixinsAppliedTest`). ForgeGradle has no
  such support, so Forge's `MixinTargetsTest` checks that the injected methods exist in Forge's patched Minecraft.
- Run `tests/login.py` as described in README.md against each disposable proxy/backend pair. It uses the
  actual game protocol and browser API. Verify packet IDs and teleport acknowledgements when adding versions.
- Website alone: `npm run dev` in `web/` with a CrackAuth running locally on port 18765; Vite forwards `/api` to it.
  `npm run lint`, `npm run typecheck` and `npm run format` (Prettier) are available. Type-check both TS projects
  with `tsc -b`. Run `npx playwright install --only-shell chromium` once, then `npm run build` and
  `npm run test:browser` to test the production bundle with mocked API responses.
- `SqlMigrationTest` defaults to H2. For a disposable MySQL or MariaDB database, set `CRACKAUTH_TEST_JDBC`
  (a `jdbc:mariadb:` URL), `CRACKAUTH_TEST_DB_USER` and `CRACKAUTH_TEST_DB_PASSWORD`. Run
  `./gradlew :velocity:test --tests '*SqlMigrationTest'`. Each external test uses a random table prefix
  and drops those tables afterward. The empty-prefix case always uses its own in-memory database.
- In `tests/login.py`, 26.4 (778) and 26.4.1 (779) apply compression after the login acknowledgement when the login success
  options enable it. Older targets enable compression immediately after receiving the threshold.
- Proxy Compatible Forge 1.3.1 fails to apply its login mixin on Forge 26.4. Use a compatible modern
  forwarding provider for 26.4 and 26.4.1 protocol tests. Never disable forwarding to make a test pass.

## Mod loaders

Only the proxy uses `crackauth:auth`; clients never register it, so each loader has to accept it on vanilla connections:

- Fabric registers `AuthPayload` both ways with Fabric API.
- Forge uses an `optional()` event channel. Frames arrive on the network thread and are handed to the server thread.
- NeoForge registers `AuthPayload` as an `optional()` play payload, which it reads without channel negotiation. Its
  listener's `send` refuses channels the client didn't register, so the backend's HELLO goes straight to the
  `Connection`.
- Forge needs `pack.mcmeta` with the target's data pack format (`dataPackFormat` in `forge/build.gradle.kts`);
  NeoForge and Fabric describe the mod's pack themselves.

## CI

`.github/workflows/ci.yml` follows Moonbase's workflow. `.github/scripts/release_matrix.py` turns
`gradle/mod-targets.json` into a matrix: one job for `:common :velocity` (which also lints and type-checks the
website and tests it in Chromium) and one per loader and minor version including its listed patch checks. Each build runs `check releaseArtifacts` and
the jars are collected into one `CrackAuth` artifact. Separate MySQL and MariaDB jobs check migrations
before release. A push to `main` that changes `projectVersion` in `gradle.properties` creates a GitHub release
`v<version>` with the tested jars, unversioned copies of them (`CrackAuth-Fabric-26.4.jar`, so
`releases/latest/download/<name>` links stay stable; the README lists them) and a changelog of commits since the previous tag (versions with a `-` suffix are
prereleases). There is no Modrinth publishing.

## Security model

These are invariants; don't weaken them.

- Only connections the join gate (`JoinGate`) lets through skip Mojang authentication: cracked hostname, existing
  active non-locked-out account, non-premium name, and (with `require-web-grant`) a matching grant, spent on use.
- Cracked players get offline-mode (version 3) UUIDs, which can't collide with premium (version 4) UUIDs.
  Restrictions (confinement, login lock, LuckPerms contexts, backend freeze) apply only to offline-mode players with
  offline-mode UUIDs. An offline-mode login with an offline-mode UUID that CrackAuth didn't approve is refused.
- Premium-name checks happen before the account is looked at, fail closed when Mojang is unreachable, and can't be
  turned off. Premium names seen on join are recorded in `protected_names`.
- The proxy unfreezes a player by sending the backend an `AuthFrame`: HMAC-SHA256 with the shared secret, expires
  after 30 seconds, single use (`NonceCache`). The proxy drops any client message on the frame channel. A missing or
  wrong secret means nobody is unfrozen. The backend still requires modern forwarding. During rotation only,
  backends also accept a second key from `config/crackauth-rotation.txt` with the same nonce cache.
  BackendProtocol HELLO is [1, frame version, timeout seconds (unsigned big-endian short), key loaded].
  ACK is [2, frame version, 16-byte frame nonce]. Only a legacy one-byte HELLO permits a one-byte ACK.
  Never use an ACK to authorize a player. The signed frame layout stays v1.
  BackendLink waits for HELLO, ServerPostConnect and authenticated proxy state in any order. A missing HELLO
  after five seconds, incompatible version, unconfigured key or exhausted delivery disconnects only the current
  offline connection on a managed server. FrameDelivery sends the same bytes up to three times a second apart.
  BackendHandshake can repeat the ACK for an exact retry without unlocking twice. Preserve its owner on respawn
  and share NonceCache across players, reconnects and rotation keys.
- Keep the full crackauth.admin permission and check delegated nodes on every subcommand, help entry and
  suggestion. Doctor checks command ownership, known auth plugins, SQL timing and pool stats, and a one-use
  HEAD probe to the configured public URL. Count backend results once at the terminal transition.
- Diagnostics runs on the command worker. Status checks the schema and reports the latest observation per
  server. Doctor also pings registered servers concurrently with a three-second deadline. A ping cannot prove
  mod installation. Keep limbo and premium players out of handshake tracking.
- Match pending decisions by exact username and remote socket address, including the source port.
  Keep the join policy with each decision. Reject it if the rules change before login, so a reload
  cannot combine a grant-free decision with a challenge-free session.
- A session belongs to one Velocity Player instance. Confirm account ID, UUID, name, status and auth_version
  and recheck name protection before accepting a pending login or completing a challenge. Record each premium
  join even after a manual unprotect. Only the owning disconnect may end the session. Keep a single deadline
  per session across reloads. Timeouts and approvals compete for the same challenge. Backend timeouts keep the
  packet lock until disconnect and reject late frames.
- Cracked players only ever reach the servers in `servers` and `limbo-servers` (`ProxyListener`): the initial server
  comes from their hostname's `forced-hosts` entry, switches elsewhere are denied, and a kick falls back through the
  hostname's servers, then `servers`, then `limbo-servers`, skipping any that kicked them in the last minute, never
  to another server. Every server in `servers` must run the mod, since the proxy alone can't freeze a player; the
  proxy answers a backend's HELLO and sends frames only to those. Limbo servers have no mod: they are only for
  waiting (PicoLimbo).
- VelocityLimboHandler: a redirect to a limbo server that another plugin set on a kick from a server is kept, and a
  switch out of limbo to a server outside the lists is turned into one to the hostname's first server.
- Until logged in:
  - Proxy: blocks chat, every command except `/login` (no aliases, other commands are hidden), server switches (a locked
    player stays on the server they joined; a kick from it sends them to limbo, or disconnects them without one), and
    plugin messages other than the client's brand and channel registration.
  - Backend (`LockedPackets`, `LockedConnectionMixin`): drops every serverbound packet except an allowlist that keeps
    the connection alive (keep-alives, teleport confirmations, chunk acknowledgements, client settings, resource-pack
    answers, closing a screen, leaving the death screen). Anything else, including packets a future Minecraft
    version adds, is dropped. The player is put back where they joined, resynced, and can't be hurt
    (`LockedDamageMixin`). On unlock the mod resends commands and inventory.
- Browser approval codes are bound to the account and the waiting connection; nothing secret crosses the Minecraft
  connection.

## Website

- `/security` manages passkeys and one-use recovery codes. `/recover` takes a code in the POST body only.
  Cookies own GET `/api/credentials` and GET `/api/pending`. Poll pending every three seconds on visible signed-in
  pages when browser login is enabled. Preview and decide using the same waiting code. Require a JSON boolean
  for `approve` and reject malformed decisions without spending the code. A denial consumes the
  challenge and leaves the game locked until disconnect. Password and browser decisions share that claim.
- POST endpoints under `/api/` include `passkey-begin`, `passkey-signin`, `passkey-enroll`, `passkey-add`,
  `passkey-remove`, `recovery-generate`, `recovery-disable` and `recover`. Require the current password for
  management. Use Yubico WebAuthn with discoverable credentials, user verification, the configured origin and
  host, and bounded single-use two-minute challenges. Bind enrollment to browser ID, account and auth_version.
  Accept larger JSON bodies only for WebAuthn responses. Do not log credentials or codes.
- For the opt-in Chromium virtual authenticator test, run `npm run test:browser` in web with
  `CRACKAUTH_TEST_WEB_PORT`, `CRACKAUTH_TEST_USER` and `CRACKAUTH_TEST_PASSWORD` set for a fresh disposable
  account on the packaged website at http://localhost on that port. The test resets its password and makes
  eleven POST requests. Allow enough requests per minute on the disposable instance.

- One column, no site name, always dark (near-black background), loads nothing from other hosts. Page links and the
  account menu appear only once signed in.
- Pages: `/` (sign in, authorize a join, join pass with countdown), `/invite#<token>`, `/reset#<token>`, `/approve#<code>`,
  `/password`, `/rename`, `/sessions`, `/history`. Fragments keep tokens out of HTTP request URLs and
  Referer headers. ResetPage strips the fragment on load and only sends the token in JSON POST bodies.
- JSON API under `/api/`: `GET /api/config`, `/api/session`, `/api/sessions`, `/api/history?before=<id>`; `POST /api/revoke`, `/api/invite`, `/api/signup`, `/api/signin`,
  `/api/signout`, `/api/signout-all`, `/api/play`, `/api/approval`, `/api/approve`, `/api/password`, `/api/rename`,
  `/api/reset-link` (preview) and `/api/reset-password` (redeem).
  Every `POST` must be `application/json`, pass the `Origin` check and stay within `web.requests-per-minute` per
  network.
- Ignore outdated link lookups. Keep each approval decision tied to the code that produced its preview.
  Clear account-specific forms, passes and approvals on sign-out. Cache only successfully loaded assets.
- Responses carry a strict CSP (scripts, styles and fonts from the site only), `no-referrer`, `DENY` framing and
  `nosniff`.
- Sessions: one cookie with a random 256-bit token; only its SHA-256 is stored. `HttpOnly`, `SameSite=Strict`, and
  with an `https://` public URL also `Secure` and named `__Host-crackauth`.
- Invite and reset tokens are 256 random bits; only the SHA-256 is stored, so a link is shown once.

## Database

Tables use the configured prefix (default `crackauth_`); times are epoch milliseconds. The schema is a public
contract for admins running their own sign-up site (documented in `README.md`), so treat changes as breaking.

- `SqlDatabase` owns migration readiness for all callers. `SqlSchema` checks the existing version before DDL,
  quotes the schema table even with an empty prefix, and checks JDBC index metadata before creating indexes.
  `SqlAccess` manages browser sessions, grants and remembered networks. Scan all valid grants in bounded
  pages, newest first. Group and forget remembered addresses by the configured prefix.
- Schema 4 adds `accounts.auth_version` and `retired_players(player_id)`. Only migration may fill a null
  player ID. Reject invalid or non-v3 UUIDs on account reads. Reserve player IDs on deletion and
  check both live and retired IDs on allocation. Earlier deletions are unknowable without external records.
- Lock the account row for issuance and revocation. Reject stale auth_version on delayed writes. Bans, deletes,
  password resets and global sign-outs clear grants, remembered logins and browser sessions atomically.
  Website password changes lock and recheck the requesting browser after hashing and retain only that browser.
  Disconnect the local game on revocation.
  Renames compare the original account ID, exact name, status and auth_version under lock.
  Hash upgrades compare the old hash under lock and leave access intact. Preserve higher Argon2 cost parameters.
- Schema 5 adds `audit_log`. Scope history by immutable account ID. Only the admin command can query the
  global log. Use descending exclusive ID cursors, with 20 events per web page and 10 per admin page.
  Apply `audit-retention-days` (default 30) on reads and in the periodic purge, even after account deletion.
  Best-effort writes must never undo an action. Never store raw command text, tokens, passwords, approval codes
  or request bodies. Web responses omit admin identity and audit subjects.
- Schema 7 adds passkeys, recovery_codes, invite_networks and optional invite restrictions. Check and
  advance a key's signature counter in the session transaction. Lock account and browser for credential edits.
  Store only hashes of recovery codes. Redeem under the account lock and revoke access just like a reset link.
  Recovery clears passkeys and spends one code. Administrative reset and deletion clear both sets. A password
  change clears codes and keeps passkeys. Lock the invite before enforcing exact name, lifetime uses and
  hashed per-prefix counters. Recheck expiry at spend time after hashing and lock acquisition.
  Roll all three back together on a failed sign-up.
- Schema 6 adds `password_resets`. Only admins issue links, one per active account, for 15 minutes.
  Require a running website listener before issuing a link. Lock the account before replacing or spending
  the token. Recheck name, version and expiry after hashing.
  The conditional spend, password update and global revocation must commit together. Clear links on all
  global revocations. Never create a session on redemption. Audit the link owner, even if a different
  account is signed in. Keep console output private.
- Session lists derive ownership from the resolved cookie. POST /api/revoke takes a string id and a kind
  (browser, network, grant, game). Match the active row AND account in the delete. Game IDs are random per
  connection and independent of approval codes. Only disconnect the exact game on this proxy.
- Addresses are 4 bytes (IPv4) or 16 bytes (IPv6); IPv4-mapped IPv6 is stored as 4 bytes.
- `status` other than `ACTIVE` counts as disabled.
- Password hashes are PHC strings. CrackAuth writes Argon2id; it accepts Argon2i/d and bcrypt and rehashes them (and
  Argon2id below the configured cost) on login.

## Config and messages

- On start and reload, `ConfigFiles` adds missing keys to `config.yml` and `messages.yml` with their defaults and
  comments, keeping changed values and the user's comments. A message still equal to a value an earlier version
  shipped (`superseded.yml`) gets the new default, or is removed if unused. A file that doesn't parse is never
  rewritten. When you change a shipped message, add the old value to `superseded.yml`.
- `forced-hosts` is free-form. `YamlFile` rejects duplicate keys and never adds the bundled example
  hostname to an existing section. Old
  `hostnames` + `server` are migrated to `forced-hosts` + `servers` before missing keys are added
  (`ConfigFiles.migrateServers`); `SettingsLoader` refuses the old keys if they are still there.
- Old versions kept messages under `messages:` in `config.yml`; they are migrated to `messages.yml` under new names
  (`login-wrong` → `login.wrong`, `banned` → `disconnect.banned`, ...).
- Messages are MiniMessage. Placeholder values are inserted as plain text. Every message can use `<url>` and `<host>`.
  Commands in messages are clickable with a hover: complete commands run, ones needing arguments are suggested.
  `/crackauth invite` and `/crackauth revoke <id>` are suggested, never run, so a stray click does nothing.
  Placeholders inside `<click:...>` arguments are filled in (`ClickArguments`).

## Moonbase

CrackAuth's LuckPerms contexts only affect Moonbase's checks with an uncommitted change in the Moonbase repository:

- `VelocityAccessController` evaluates permission checks with every context LuckPerms calculates for the player.
  `server` is still the backend's name, and backend contexts take precedence over calculated ones with the same key.
- `PermissionContexts` implements that merge, with tests.
- The Moonbase README describes the new behaviour.
