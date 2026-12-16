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

Needs Java 25 and Node.js with npm.

```bash
./gradlew build releaseArtifacts
```

- Jars land in `build/releases/`. The Velocity jar is the shadow jar.
- Mod targets are listed per loader in `gradle/mod-targets.json` (Fabric 26.1–26.4, Forge and NeoForge 26.3–26.4),
  read by `settings.gradle.kts` and by CI. Projects are named `<loader>-<minecraft>`.
- `-PreleaseBuildProjects=":forge-26.3"` (or `":velocity"`, or several separated by spaces) includes only those
  projects; CI builds each jar in its own job this way.
- Minecraft 26.x is unobfuscated, so the shared mixins use official names with `remap = false` and need no refmap on
  any loader. Forge reads them from the jar manifest's `MixinConfigs`, NeoForge from `neoforge.mods.toml`, Fabric from
  `fabric.mod.json`.
- The Velocity build runs `npm ci` and `npm run build` in `web/` and puts `web/dist` into the jar's `web/` folder.
- Tests run on every target. The Fabric and NeoForge tests start Minecraft through the loader's JUnit support (Fabric
  Loader's, ModDevGradle's `unitTest`) and check that every mixin applied (`MixinsAppliedTest`). ForgeGradle has no
  such support, so Forge's `MixinTargetsTest` checks that the injected methods exist in Forge's patched Minecraft.
- Website alone: `npm run dev` in `web/` with a CrackAuth running locally on port 18765; Vite forwards `/api` to it.
  `npm run lint`, `npm run typecheck` and `npm run format` (Prettier) are available.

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
website) and one per mod target. Each runs `check releaseArtifacts`; the jars are then collected into one
`CrackAuth` artifact. A push to `main` that changes `projectVersion` in `gradle.properties` creates a GitHub release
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
- Diagnostics runs on the command worker. Status checks the schema and reports the latest observation per
  server. Doctor also pings registered servers concurrently with a three-second deadline. A ping cannot prove
  mod installation. Keep limbo and premium players out of handshake tracking.
- A session belongs to one Velocity Player instance. Confirm account ID, UUID, name, status and auth_version
  before accepting a pending login or completing a challenge. Only the owning disconnect may end the session.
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

- One column, no site name, always dark (near-black background), loads nothing from other hosts. Page links and the
  account menu appear only once signed in.
- Pages: `/` (sign in, authorize a join, join pass with countdown), `/invite#<token>`, `/approve#<code>`,
  `/password`, `/rename`. Tokens and codes sit after `#` so they never reach the server, logs or `Referer`; the
  invite page strips the token from the address bar after sign-up.
- JSON API under `/api/`: `GET /api/config`, `/api/session`; `POST /api/invite`, `/api/signup`, `/api/signin`,
  `/api/signout`, `/api/signout-all`, `/api/play`, `/api/approval`, `/api/approve`, `/api/password`, `/api/rename`.
  Every `POST` must be `application/json`, pass the `Origin` check and stay within `web.requests-per-minute` per
  network.
- Responses carry a strict CSP (scripts, styles and fonts from the site only), `no-referrer`, `DENY` framing and
  `nosniff`.
- Sessions: one cookie with a random 256-bit token; only its SHA-256 is stored. `HttpOnly`, `SameSite=Strict`, and
  with an `https://` public URL also `Secure` and named `__Host-crackauth`.
- Invite tokens are 256 random bits; only the SHA-256 is stored, so a link is shown once.

## Database

Tables use the configured prefix (default `crackauth_`); times are epoch milliseconds. The schema is a public
contract for admins running their own sign-up site (documented in `README.md`), so treat changes as breaking.

- Schema 4 adds `accounts.auth_version` and `retired_players(player_id)`. Reserve player IDs on deletion and
  check both live and retired IDs on allocation. Earlier deletions are unknowable without external records.
- Lock the account row for issuance and revocation. Reject stale auth_version on delayed writes. Bans, deletes,
  password resets and global sign-outs clear grants, remembered logins and browser sessions atomically.
  Website password changes retain only the requesting browser. Disconnect the local game on revocation.
  Hash upgrades compare the old hash under lock and leave access intact.
- Web audit logs use server-selected actions, account identity and status only. Never log request bodies.
- Addresses are 4 bytes (IPv4) or 16 bytes (IPv6); IPv4-mapped IPv6 is stored as 4 bytes.
- `status` other than `ACTIVE` counts as disabled.
- Password hashes are PHC strings. CrackAuth writes Argon2id; it accepts Argon2i/d and bcrypt and rehashes them (and
  Argon2id below the configured cost) on login.

## Config and messages

- On start and reload, `ConfigFiles` adds missing keys to `config.yml` and `messages.yml` with their defaults and
  comments, keeping changed values and the user's comments. A message still equal to a value an earlier version
  shipped (`superseded.yml`) gets the new default, or is removed if unused. A file that doesn't parse is never
  rewritten. When you change a shipped message, add the old value to `superseded.yml`.
- `forced-hosts` is free-form: `YamlFile` never adds the bundled example hostname to an existing section. Old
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
