# CrackAuth

CrackAuth lets invited players who have no Minecraft account join the servers you choose behind a Velocity proxy.
Players with Minecraft accounts aren't affected.

| Part | Jar | Where it goes |
|---|---|---|
| Velocity plugin | `CrackAuth-Velocity-<version>.jar` | the proxy's `plugins/` |
| Fabric mod | `CrackAuth-Fabric-<minecraft>-<version>.jar` | each cracked server's `mods/`, with Fabric API |
| Forge mod | `CrackAuth-Forge-<minecraft>-<version>.jar` | each cracked server's `mods/` |
| NeoForge mod | `CrackAuth-NeoForge-<minecraft>-<version>.jar` | each cracked server's `mods/` |

Each cracked server needs one mod, for its loader and Minecraft version:

| Loader | Minecraft |
|---|---|
| Fabric | 26.1, 26.2, 26.3, 26.4, 26.4.1 |
| Forge | 26.3, 26.4, 26.4.1 |
| NeoForge | 26.3, 26.4, 26.4.1 |

Use the **26.4 jar** for Minecraft **26.4.1** on all three loaders. Each minor version has one jar.
For 26.4.1 use Fabric API for 26.4.1, Forge 68 or NeoForge 26.4.1, and a Velocity build supporting
protocol 779 (tested with Velocity 4.4.1). Every part needs Java 25.

Jars are on the [releases page](https://github.com/thaddeuskkr/CrackAuth/releases). Each release also has every jar
without the version in its name, so these links always give the latest release (prereleases excluded):

```
https://github.com/thaddeuskkr/CrackAuth/releases/latest/download/CrackAuth-Velocity.jar
https://github.com/thaddeuskkr/CrackAuth/releases/latest/download/CrackAuth-<loader>-<minecraft>.jar
```

For example `CrackAuth-Fabric-26.4.jar` or `CrackAuth-NeoForge-26.3.jar`. With the `itzg/minecraft-server` and
`itzg/mc-proxy` Docker images, put the link in `MODS` or `PLUGINS`: the jar is downloaded again on start whenever a
newer release exists.

## How it works

1. **Sign up.** An admin creates an invite link with `/crackauth invite`. The player opens it, picks a name and a
   password, and can play right away. Nobody can sign up without a link.
2. **Join.** The player connects through a cracked hostname, such as `cracked.example.net`, using exactly their
   account name. Every other connection authenticates with Mojang as usual.
3. **Approve.** The player is frozen until they prove it's them. The game shows a link and an eight-letter code; they
   can also leave the website open while signed in. A waiting connection appears automatically with its server,
   address, time and countdown. Check that the code matches your game before clicking **Approve and play**.
   Choose **Deny and disconnect** for an unexpected request. Only the account being used can see that request.
   If your browser session expires, sign in again from the game link. Reconnecting gives you a new code.
   - Add `password` to `login-methods` to also allow `/login <password>` in game.
   - With `remember-login` set (such as `7d`), joins from the same network skip this step for that long.
4. **Play.** The player is unfrozen. They can switch between the cracked `servers`, but never to any other server.

For more protection, `join.require-web-grant: true` makes players also click **Authorize a join** on the website
before each join. Any other connection under their name is then refused before it reaches the server.

## Premium players are safe

- Only connections through your cracked hostnames (`forced-hosts`) are affected.
- Names that belong to a Minecraft account, or that any premium player has joined with, always go to Mojang. They
  can't be registered, and a cracked player can't log in with one. If Mojang can't be reached, CrackAuth refuses
  rather than lets in.
- If a Minecraft account is later renamed to a cracked player's name, the premium player gets it, and the cracked
  player is asked to pick a new name on the website. They keep their UUID, inventory and permissions.
- Cracked players get offline-mode UUIDs, which never match a Minecraft account's, so their data stays separate.
- Keep `online-mode = true` on the proxy. The backend only unfreezes a player when the proxy sends a signed message
  using a shared secret.

Plugins that store data by name instead of UUID may mix up a cracked player and a premium player who once had the
same name.

## Setup

### 1. Velocity

1. Put `CrackAuth-Velocity-<version>.jar` in `plugins/`. LuckPerms and Moonbase are optional.
2. Keep `online-mode = true` and `player-info-forwarding-mode = "MODERN"` in `velocity.toml`.
3. Add the cracked servers to `[servers]`. Leave any that only cracked players use out of `try`, so premium players
   don't land there.
4. Start the proxy once to create `plugins/crackauth/config.yml`, then edit it (every key is documented in the file):
   - `servers`: the servers from `[servers]` cracked players may play on, such as a lobby and a survival server.
     Once logged in, they can switch between these freely.
   - `forced-hosts`: the hostnames cracked players connect with, each with the servers it sends them to, like
     Velocity's `[forced-hosts]`:
     ```yaml
     forced-hosts:
       cracked.example.net: [lobby]
       survival.example.net: [survival, lobby]
     servers:
       - lobby
       - survival
     ```
     List each hostname only once. Put its fallback servers in the same list, in order.
     Players start on a hostname's first server. If they can't connect or are kicked, they go to the next one, then
     to the rest of `servers`; they're disconnected only when none is left. Point the hostnames at the proxy in DNS,
     and use them only for cracked access.

     A `config.yml` from an earlier version, with `hostnames` and one `server`, is converted to these on start.
   - `limbo-servers` (optional): limbo servers such as [PicoLimbo](https://github.com/Quozul/PicoLimbo) where cracked
     players wait when none of `servers` can take them. See [Limbo servers](#limbo-servers).
   - `database`: a MariaDB or MySQL database. Put the password in the `CRACKAUTH_DB_PASSWORD` environment variable.
   - `web.public-url`: the website's HTTPS address.
5. Create a shared secret, e.g. `openssl rand -base64 48`, and give it to the proxy with the `CRACKAUTH_SECRET`
   environment variable, a file named by `CRACKAUTH_SECRET_FILE`, or `plugins/crackauth/secret.txt`. Without it,
   every cracked login is refused.
6. Restart the proxy.

### 2. The cracked servers (Fabric, Forge or NeoForge)

Do this on **every** server in `servers`. The mod is what keeps a player who hasn't logged in yet from moving or
doing anything; without it, a server can't be listed.

1. Put the CrackAuth jar for your loader and Minecraft version in `mods/` (on Fabric, with Fabric API), alongside
   a Velocity modern forwarding mod for that exact Minecraft version. **Forge 26.4 and 26.4.1** need special care.
   Proxy Compatible Forge 1.3.1 worked in testing on 26.3 but failed at login on 26.4. Tests on 26.4 and
   26.4.1 used a separate test-only modern forwarding adapter. Verify forwarding
   with a real login before opening the server to players.
2. Keep `online-mode=false` in `server.properties`. Turn the whitelist off, or whitelist the players' UUIDs
   (`/crackauth info <name>` shows them).
3. Give it the **same** secret: `CRACKAUTH_SECRET`, `CRACKAUTH_SECRET_FILE`, or `config/crackauth-secret.txt`.

Install the mod only on servers in `servers`. It freezes every player with an offline-mode UUID until the proxy
unfreezes them, so on a server reached any other way it would freeze everyone without a Minecraft account.

**Upgrade the proxy and all backend mods together before reopening joins.** The new proxy accepts the
previous one-byte handshake if the mod supports acknowledgements. Older mods that never acknowledge
logins will cause disconnects. Older proxies may ignore the new handshake.

#### Checking backend connections

Run `/crackauth status` to check database access, the built-in website listener, proxy secret and protocol,
and the most recent handshake observed on each configured backend since startup. Run `/crackauth doctor`
to also ping registered servers, check for legacy mods and conflicting login timeouts, and see database
latency, pool usage, command conflicts and other known authentication plugins. Counts of confirmed and
failed handshakes are local to this proxy and reset on restart.

Doctor sends a three-second HEAD request to the configured public website and checks that the same
CrackAuth instance answers. Allow HEAD on `/api/config` and preserve query strings and response headers.
A distinct forwarded address indicates the configured trusted proxy supplied one. Direct connections and
some local proxy setups can show the same address. Also verify the client address from an external browser.

- **No handshake history** means the proxy has no evidence yet. A successful Minecraft ping only shows
  reachability. Join with an invited account and check for a confirmed login. Limbo servers need no mod.
- **Missing HELLO** means no usable greeting arrived within five seconds of connecting. Verify the mod is
  installed on the correct server and that the plugin channel works. A missing mod leaves players without
  the backend freeze, even during that window. Keep unverified servers out of the public rotation.
- **Incompatible protocol or missing secret** requires matching builds or a valid shared secret. Restart the
  affected server after correcting its configuration.
- **Missing acknowledgement** means the proxy sent the same signed login frame up to three times, one
  second apart, without confirmation. Check both logs, shared secrets and clock synchronization.
- Keep `login-timeout-seconds` in the backend's `config/crackauth.properties` longer than
  `join.login-timeout-seconds` on the proxy.

The proxy disconnects the affected offline player on handshake failure. A fresh connection starts a new
handshake. Premium players and configured limbo connections skip these checks.

#### Rotating the shared secret

1. Keep the current secret in place. Put the new secret in `config/crackauth-rotation.txt` on each backend
   and restart the backends one at a time. Both secrets now work on those servers.
2. Switch the proxy to the new secret and restart it.
3. Set each backend's primary secret to the new value, remove the rotation file and restart each backend.
   Confirm the second-secret warning is gone. Keep the overlap short. If a key has leaked, replace it
   immediately across the network without an overlap.

### 3. The website

The website is built into the Velocity plugin and listens on `127.0.0.1:8765` by default (`web.bind`, `web.port`).
Put an HTTPS reverse proxy in front of it.

Caddy:

```
cracked.example.net {
    reverse_proxy 127.0.0.1:8765
}
```

nginx:

```nginx
location / {
    proxy_pass http://127.0.0.1:8765;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
}
```

The website and the game must see the same client address:

- If your reverse proxy isn't on the same machine, add its address to `web.trusted-proxies`.
- Give the website and Minecraft hostnames the same DNS record types: both A only, or both A and AAAA.
- **Cloudflare:** with a Cloudflare Tunnel, set `web.client-address-header: CF-Connecting-IP`. If Cloudflare proxies
  the site directly, also add [Cloudflare's IP ranges](https://www.cloudflare.com/ips/) to `web.trusted-proxies`. A
  "DNS only" record avoids the issue entirely.

## Limbo servers

A limbo server can't run the CrackAuth mod, so it can't be in `servers`. List it under `limbo-servers` instead:

```yaml
limbo-servers:
  - limbo
```

Cracked players then go to limbo when they're kicked and no other server in their list will take them, or when every
one is down as they join. Players who haven't logged in yet can still log in from limbo, but can't leave it until
they do. List only servers where there is nothing to do, like PicoLimbo.

[VelocityLimboHandler](https://modrinth.com/plugin/velocity-limbo-handler) works with this: set its `limbo-name` to
the same server and turn on `failover-on-unexpected-server-disconnect` in `velocity.toml`. When a cracked server
restarts, its players wait in limbo and are sent back once it's up. If VelocityLimboHandler tries to send a cracked
player to a server outside `servers`, such as its `direct-connect-server`, CrackAuth sends them to the first server
for their hostname instead.

## Invite links

`/crackauth invite [uses] [expiry]` creates a link. With no arguments it allows 1 use and expires in 7 days.
The link must still be valid when the server finishes checking the sign-up.

- **uses:** a number, or `unlimited`.
- **expiry:** a duration (`30m`, `12h`, `7d`, `1d12h`), a date (`2026-12-31`), a date and time
  (`2026-12-31 18:00`), or `never`. Times use the proxy's time zone.

Optional restrictions follow the uses and expiry. For example,

```text
/crackauth invite 1 7d --name Steve --description Staff member
/crackauth invite 20 2w --network 1 --description Friday event
```

`--name` requires the exact spelling and capitalisation at sign-up. The usual premium-name checks still
apply. `--network` limits successful sign-ups per network for this link, using the configured IPv4 and IPv6
prefixes. People sharing an address may share a limit. Changing the prefixes changes how networks are
counted. `--description` is an optional staff label of up to 128 characters. Keep secrets out of labels.

Links are shown only once. `/crackauth invites` lists working links. Click an ID or use
`/crackauth inviteinfo <id> [page]` to see its creator, restrictions, uses, expiry, revocation and current
account names, including renames. Each page shows up to 20 accounts. Deleted accounts still count toward
the limits. `/crackauth revoke <id>` stops future sign-ups without disabling existing accounts.

## Configuration

Run `/crackauth reload` to apply changes to `config.yml` and `messages.yml`. Restart the proxy after changing
the database, secret or hashing costs, or enabling, disabling or moving the website. New settings are added
automatically. If join rules change while a player is connecting, they may need to authorize a new join and reconnect.
Players already waiting for approval keep their original deadline. Reloading the request or login limits
keeps attempts made within the last minute.

| Key | Default | What it changes |
|---|---|---|
| `audit-retention-days` | 30 | Keep security events and their IP addresses for 1–3650 days. |
| `join.require-web-grant` | false | Players also authorize each join on the website first. |
| `join.grant-minutes` | 10 | How long an authorization waits for the join. |
| `join.login-methods` | `[browser]` | How players log in after joining: `browser`, `password`, both, or `[]` (only with `require-web-grant`). |
| `join.approval-same-network` | false | Browser approvals only from the game's own network. |
| `join.remember-login` | off | Skip logging in from the same network for this long, e.g. `7d`. |
| `join.login-timeout-seconds` | 120 | Time to log in before being disconnected. |
| `join.max-attempts` | 3 | Wrong `/login` passwords per connection. |
| `join.lockout-failures`, `join.lockout-minutes` | 5, 15 | Wrong passwords per account and network before a lockout. |
| `join.attempts-per-minute` | 10 | Connections through a cracked hostname per network per minute. |
| `join.replace-unauthenticated` | true | A new connection replaces the same player's one that hasn't logged in. |
| `join.ipv4-prefix`, `join.ipv6-prefix` | 32, 64 | How much of an address counts as the "same network". |
| `unregistered-names` | deny | `authenticate` sends unregistered names to Mojang instead of refusing them. |
| `renames` | when-taken | When players may rename: `when-taken`, `always` or `never`. |
| `web.accent-color` | `#7c3aed` | The website's button and link colour. |
| `web.sessions.remember-days`, `web.sessions.hours` | 30, 12 | How long browsers stay signed in. |
| `web.requests-per-minute` | 10 | Website actions per network per minute. |
| `web.client-address-header` | `X-Forwarded-For` | The header your reverse proxy puts the visitor's address in. |
| `web.trusted-proxies` | `127.0.0.1`, `::1` | Addresses or ranges allowed to set that header. |

### Password policy

`password-policy` sets what new passwords need. Existing passwords aren't affected. `/crackauth policy` shows it.

| Key | Default | Meaning |
|---|---|---|
| `min-length` | 10 | At least this many characters (6 to 128). |
| `max-length` | 128 | At most this many (up to 200). |
| `require-lowercase`, `require-uppercase`, `require-digit`, `require-symbol` | false | Needs one of each. |
| `forbid-username` | true | Can't contain the player's name. |

### Messages

Everything CrackAuth says is in `messages.yml`, in [MiniMessage](https://docs.advntr.dev/minimessage/format)
format. Each message lists its placeholders above it, and every message can use `<url>` and `<host>`.

### LuckPerms and Moonbase

CrackAuth adds two LuckPerms contexts: `crackauth:offline=true` for cracked players, and
`crackauth:authenticated=true` once they've logged in. For example, to keep cracked players out of Moonbase's global
chat:

```
/lp group default permission set moonbase.channel.global.send false crackauth:offline=true
/lp group default permission set moonbase.channel.global.receive false crackauth:offline=true
```

To stop other players teleporting to servers only cracked players use with Moonbase, add them to
`utilities.teleport.cross-server.no-incoming` and `no-outgoing` in Moonbase's Velocity `config.yml`.

## Commands

`/crackauth` (alias `/cauth`) works from the console. `crackauth.admin` still grants every command.
For a limited staff role, grant only the permissions it needs. Help and suggestions follow those permissions.

| Permission | Commands |
|---|---|
| `crackauth.admin.invite` | invite, invites, inviteinfo, revoke |
| `crackauth.admin.moderate` | ban, unban, signout |
| `crackauth.admin.diagnostics` | status, doctor |
| `crackauth.admin.protect` | protect, unprotect |
| `crackauth.admin.reset` | resetpassword |
| `crackauth.admin.audit` | audit, including the global log |
| `crackauth.admin.info` | info |
| `crackauth.admin.policy` | policy |
| `crackauth.admin.rename` | rename |
| `crackauth.admin.delete` | delete |
| `crackauth.admin.reload` | reload |

Treat reset access like access to the account itself. Staff with audit or info access can see IP addresses.

| Command | What it does |
|---|---|
| `/crackauth audit [name\|-] [before]` | Show ten recent security events for one account or all accounts. |
| `/crackauth status` | Shows service status and recent backend handshakes. |
| `/crackauth doctor` | Checks server reachability, configuration and backend compatibility. |
| `/crackauth invite [uses] [expiry]` | Creates an invite link. |
| `/crackauth invites` | Lists working invite links. |
| `/crackauth inviteinfo <id> [page]` | Shows invite details and accounts created with it. |
| `/crackauth revoke <id>` | Stops an invite link. |
| `/crackauth ban <name>` / `unban <name>` | Disables or re-enables an account. |
| `/crackauth delete <name>` | Deletes an account. |
| `/crackauth info <name>` | Shows status, UUID, sign-up and last login. |
| `/crackauth resetpassword <name>` | Creates a private, single-use password reset link valid for 15 minutes. |
| `/crackauth signout <name>` | Disconnects the player, signs every browser out and clears remembered logins and join grants. |
| `/crackauth rename <name> <new name>` | Renames an account; the player keeps their UUID and data. |
| `/crackauth protect <name>` / `unprotect <name>` | Reserves a name for Minecraft accounts, or releases it. |
| `/crackauth policy` | Shows the password policy. |
| `/crackauth reload` | Reloads `config.yml` and `messages.yml`. |

Players use `/login <password>` when password login is on.

## Account security

Open **Account security** in your account menu to manage passkeys and recovery codes. Confirm changes
with your current password.

- **Passkeys** let you sign in to the website with your device's screen lock. You can add up to ten,
  name each one, see its last use and remove lost devices. After losing a device, also revoke its browser
  session. Your password still works. Passkeys require a compatible browser and a stable HTTPS domain
  matching `web.public-url` (or HTTP on localhost for testing). Switch domains only after making sure
  players can sign in another way. Game approval and join requirements remain in effect.
- **Recovery codes** come in sets of ten. Download the file and store it privately. Each code works
  once and can reset the password without an administrator. Generating another set or disabling codes
  invalidates the whole previous set. You can see how many remain but cannot view them again.

Open your account menu and choose **Sessions** to see where you're signed in. The current browser is marked.
Browser names are estimated from the device's user agent. Last active times can lag by five minutes.
You can sign out a browser, forget a remembered network, cancel an unused join pass or disconnect a game
on this proxy. Forgetting a network removes all remembered addresses within the displayed network.
Disconnecting the game leaves remembered networks intact. If you don't recognise a session, change your password.

**Login history** shows your browser and game logins, failed attempts and account changes, newest first.
It includes the address when available and uses your device's local time. A game login means the proxy
accepted the login. Use `/crackauth doctor` as an administrator to check backend delivery.

**Sign out** ends one browser session. **Sign out everywhere**, bans, deletions and password resets
disconnect the game on this proxy and clear all browser sessions, remembered logins and join grants.
Changing a password on the website keeps the current browser signed in and clears the other access listed above.
If that browser expires or is signed out before the change finishes, the password stays unchanged. Unbanning
an account does not restore old access. Automatic password hash upgrades leave sessions alone.

### Forgotten passwords

Choose **Use a recovery code** on the sign-in page if you saved one. Enter one code and a new
password, then sign in again. Recovery disconnects the game, clears sessions, passes, remembered logins,
pending reset links and passkeys, and leaves unused codes valid. Replace the set if anyone else may have it.

A regular password change keeps passkeys and clears recovery codes. An administrator-issued password
reset clears both on completion. Review passkeys if you suspect someone else accessed the account.

Without a recovery code, ask a server administrator for a reset link. Administrators should verify the player's identity before
running `/crackauth resetpassword <name>` and send the link privately. Anyone with it can choose the
account's password. The command requires an active account and a running built-in website.

Open the full link, choose a password and sign in again. The link works once, expires after 15 minutes
and replaces any previous link. Issuing or opening it leaves existing access unchanged. Completing
the reset signs the account out everywhere and clears the failed-password lockout for the network
where you reset it. A password change, global sign-out, ban or deletion cancels
a pending link. If a link was shared by mistake, use `/crackauth signout <name>` to cancel it.

### Reviewing the audit log

Use `/crackauth audit` for recent events or `/crackauth audit Steve` to follow one account across name
changes. Click **Older events**, or use `/crackauth audit - 123` for events before #123 across all accounts.
The command requires `crackauth.admin.audit` or `crackauth.admin`. It shows the time, actor, action, target, result code and IP address
when available. A result of 200 means success, 401 means authentication failed and 429 indicates a lockout.

The database records website account actions, game authentication attempts, approval decisions, completed
administrative changes and reload requests. It omits passwords, tokens, approval codes and request bodies.
History starts at upgrade. Events survive account deletion until the retention period ends. Cleanup runs
every ten minutes. Shortening retention can permanently remove older entries. The proxy logs a warning
if it cannot save an event. Protect the database and manage proxy log retention separately.

## Things to keep in mind

- **`/login` is sent unencrypted**, so anyone on the network path could read it. Browser approval avoids this. If you
  allow passwords, keep `require-web-grant` on.
- **Only approve your own connections.** Approving a code someone else sends you lets them in as you.
- **Remembered logins and grants are tied to a network.** Anyone on the same network (a shared house, school or
  public Wi-Fi) who knows a player's name could join as them while one is active. Keep `remember-login` short or off
  if that's a concern.
- **Console output can retain invite and reset links.** Use a private, encrypted admin connection and
  restrict access to console logs and chat history.
- **Keep the secret private.** Anyone with it can unfreeze players.

## Using your own sign-up site

You can manage accounts from your own site by writing to CrackAuth's database tables directly. Times are
milliseconds since the epoch; tables use the prefix `crackauth_` by default.

Back up your database before upgrading. Schema 5 adds the audit log and schema 6 adds password
reset links. Schema 7 adds passkeys, recovery codes and invite restrictions. Upgrades run automatically
and keep existing UUIDs. If migration fails, account access
stays closed while the proxy retries. If the database uses a newer schema, upgrade CrackAuth before
using it with that database. Deletions before schema 4 cannot be reconstructed. If you have older deleted players'
UUIDs, reserve them before accepting new registrations.

- **`crackauth_password_resets`** holds one pending link per account. Columns are `account_id` (primary key),
  `token_hash` (unique SHA-256 hex) and `expires_at`.
- **`crackauth_audit_log`**: `id`, `created_at`, `account_id` (nullable), `actor`, `subject`, `action_name`,
  `result_code` and `address` (nullable). Direct changes made by other sites are not automatically logged.
- **`crackauth_retired_players`**: `player_id` (UUID, primary key). Never assign a retired ID to a new account.
  On deletion insert the old ID in this table in the same transaction that removes the account.
- **`crackauth_accounts`**: `player_id` (version 3 UUID, unique, never changes), `username` (exact case), `username_key`
  (lowercase, unique), `password_hash`, `status` (`ACTIVE` or `DISABLED`), `created_at`; optional
  `created_address` and `invite_id`. Set `player_id` explicitly on new accounts. CrackAuth refuses accounts
  with missing, malformed or non-version-3 IDs during normal operation. Leave `auth_version` at
  its default of zero. When revoking access, increment it and clear that account's grants, remembered logins,
  browser sessions and password reset links in the same transaction. Use the proxy commands to disconnect active players.
  CrackAuth fills `last_login_at` and `last_login_address`.
- **`crackauth_join_grants`**: `account_id`, `address` (4 bytes for IPv4, 16 for IPv6; store IPv4-mapped IPv6 as 4
  bytes), `created_at`, `expires_at`. Leave `used_at` NULL.
- **`crackauth_remembered_logins`**: `account_id`, `address`, `created_at`, `expires_at`. Delete an account's rows
  to make it log in again.
- **`crackauth_web_sessions`**: signed-in browsers; `token_hash` is the SHA-256 of the cookie.
- **`crackauth_protected_names`**: add a row to protect a name.
- **`crackauth_invites`**: `token_hash` (SHA-256 hex), `max_uses` (NULL for unlimited), `uses`, `expires_at`
  (NULL for never), `revoked_at`, `created_by`, `created_at`, plus optional `restricted_name`, `network_limit` and
  `description`. Lock the invite and check all restrictions before spending a use.
- **`crackauth_invite_networks`** tracks `uses` by `invite_id` and `network_hash` (SHA-256 hex of the decimal
  invite ID, a colon and the masked network with prefix length, for example `42:192.0.2.0/24`). Update the
  counter, invite and account atomically. Use the built-in sign-up flow if your site cannot enforce these limits.
- **`crackauth_passkeys`** stores binary `credential_id`, `user_handle` and COSE `public_key`, plus `account_id`,
  `sign_count`, `label`, `created_at` and nullable `last_used`.
- **`crackauth_recovery_codes`** stores only `account_id` and `token_hash` (SHA-256 hex). Delete both credentials
  and codes on account deletion or administrative password reset. Use the built-in website for registration
  and recovery.

Passwords are Argon2id PHC strings, as made by PHP's `password_hash($p, PASSWORD_ARGON2ID)`, Python's
`argon2-cffi` or Node's `argon2`. Argon2i/d and bcrypt are accepted and upgraded on login. Automatic upgrades
keep higher Argon2 memory, iteration and parallelism settings. Names must match
`[A-Za-z0-9_]{3,16}`.

## Building

Needs Java 25 and Node.js with npm. Gradle can download an additional JDK for NeoForge's build tools.

```bash
./gradlew build releaseArtifacts
```

The jars land in `build/releases/`.

### Testing a local login

`tests/login.py` runs an opt-in login test against a disposable local Velocity proxy and one backend.
Use a proxy that supports the Minecraft version being tested (Velocity 4.4.1 works for 26.4 and 26.4.1),
modern forwarding, the matching CrackAuth jars and secret, a test account with a non-premium name,
browser approval and `remember-login: off`. Allowlist the account's UUID if required. Use a loopback
HTTP website with a matching `web.public-url` for this test. Set `CRACKAUTH_TEST_PASSWORD` in your shell.

```bash
python3 tests/login.py 26.4.1 TestPlayer --host cracked.example.net --proxy-port 25565 --web-port 8765
```

Run it once per loader and version, with the proxy routing to that backend. It acknowledges the initial
teleport, checks the locked command tree and matches the live browser request to the in-game code.
It approves the connection through the website API, rejects a replay, checks that backend commands
return and disconnects the game via Sessions. It uses Python 3.8 or later and only connects to loopback.

## License

CrackAuth is released under the [MIT License](LICENSE).
