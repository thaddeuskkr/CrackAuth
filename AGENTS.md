# AGENTS.md

Notes for agents working on CrackAuth. User-facing documentation lives in `README.md`; keep it free of the
implementation detail below, and update both when behaviour changes.

## Layout

| Path | What |
|---|---|
| `common/` | Code shared by both sides: `AuthFrame` (HMAC frame), `NonceCache`, `Secrets` (secret lookup), `Usernames`. |
| `velocity/` | The Velocity plugin. Packages: `gate` (join gate, `/login`, sessions, renames), `mojang` (premium-name checks), `security` (hashing, invite tokens, rate limits, lockouts, address prefixes), `storage` (SQL store), `web` (built-in web server and API), `config` (settings, `config.yml`/`messages.yml` loading and upgrading), `command`. |
| `velocity/src/main/resources/` | Default `config.yml` and `messages.yml` (every key documented inline), and `superseded.yml` (message values shipped by earlier versions, used when upgrading). |
| `fabric/` | The Fabric mod source, shared by every target. `fabric/targets/<minecraft>/` are per-version Gradle projects using `fabric/build.gradle.kts`. |
| `web/` | The website: React, Tailwind CSS and shadcn/ui, built with Vite. Has its own `.git`. |

## Building and testing

Needs Java 25 and Node.js with npm.

```bash
./gradlew build releaseArtifacts
```

- Jars land in `build/releases/`. The Velocity jar is the shadow jar.
- `-PfabricTargets=26.3` builds only that Fabric target; `-PfabricTargets=none` builds only the Velocity plugin.
- Fabric targets are listed in `settings.gradle.kts` (26.1–26.4).
- The Velocity build runs `npm ci` and `npm run build` in `web/` and puts `web/dist` into the jar's `web/` folder.
- Tests run on every target. The Fabric tests start Minecraft through Fabric Loader's JUnit support and check that
  every mixin applied (`MixinsAppliedTest`).
- Website alone: `npm run dev` in `web/` with a CrackAuth running locally on port 18765; Vite forwards `/api` to it.
  `npm run lint`, `npm run typecheck` and `npm run format` (Prettier) are available.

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
  wrong secret means nobody is unfrozen. The backend still requires modern forwarding.
- Until logged in:
  - Proxy: blocks chat, every command except `/login` (others are hidden from the client), server switches, and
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

- Addresses are 4 bytes (IPv4) or 16 bytes (IPv6); IPv4-mapped IPv6 is stored as 4 bytes.
- `status` other than `ACTIVE` counts as disabled.
- Password hashes are PHC strings. CrackAuth writes Argon2id; it accepts Argon2i/d and bcrypt and rehashes them (and
  Argon2id below the configured cost) on login.

## Config and messages

- On start and reload, `ConfigFiles` adds missing keys to `config.yml` and `messages.yml` with their defaults and
  comments, keeping changed values and the user's comments. A message still equal to a value an earlier version
  shipped (`superseded.yml`) gets the new default, or is removed if unused. A file that doesn't parse is never
  rewritten. When you change a shipped message, add the old value to `superseded.yml`.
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
