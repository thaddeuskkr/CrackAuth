package dev.tkkr.crackauth.velocity.web;

import dev.tkkr.crackauth.common.Usernames;
import dev.tkkr.crackauth.velocity.config.PasswordPolicy;
import dev.tkkr.crackauth.velocity.config.Settings;
import dev.tkkr.crackauth.velocity.gate.AccountRenamer;
import dev.tkkr.crackauth.velocity.mojang.NameGuard;
import dev.tkkr.crackauth.velocity.mojang.PremiumNames;
import dev.tkkr.crackauth.velocity.security.AddressPrefix;
import dev.tkkr.crackauth.velocity.security.InviteTokens;
import dev.tkkr.crackauth.velocity.security.Lockouts;
import dev.tkkr.crackauth.velocity.security.PasswordHasher;
import dev.tkkr.crackauth.velocity.storage.Account;
import dev.tkkr.crackauth.velocity.storage.AccountStore;
import dev.tkkr.crackauth.velocity.storage.AccountStore.AccessKind;
import dev.tkkr.crackauth.velocity.storage.Audit;
import dev.tkkr.crackauth.velocity.storage.Invite;
import dev.tkkr.crackauth.velocity.storage.Credentials;
import dev.tkkr.crackauth.velocity.storage.StoreException;
import dev.tkkr.crackauth.velocity.storage.WebSession;

import java.net.InetAddress;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Supplier;

/**
 * What the website does: check an invite link, sign up with one, sign a browser in and out, authorize a join from
 * the visitor's address, approve a connection waiting in game, and change a password. Blocks on the database, on
 * hashing and on Mojang. Messages are plain text.
 *
 * <p>A signed-in browser holds a random token in an HttpOnly cookie; only the token's SHA-256 is stored, so the
 * database alone can't be used to sign in.
 */
public final class WebAccounts {
    /** A browser session to give the visitor: the cookie's token, whether it outlives the browser, and its expiry. */
    public record NewSession(String token, boolean persistent, long expiresAt, long accountId) {
    }

    /**
     * The result of a request: an HTTP status, a message for the visitor, any data the page shows, and the session
     * cookie to set or clear.
     */
    public record Outcome(int status, String message, Map<String, Object> data, NewSession session,
                          boolean signOut) {
        public boolean ok() {
            return status == 200;
        }

        static Outcome ok(String message, Map<String, Object> data) {
            return new Outcome(200, message, data, null, false);
        }

        static Outcome error(int status, String message) {
            return new Outcome(status, message, Map.of(), null, false);
        }

        static Outcome error(String message) {
            return error(400, message);
        }

        Outcome withSession(NewSession session) {
            return new Outcome(status, message, data, session, false);
        }

        Outcome signingOut() {
            return new Outcome(status, message, data, null, true);
        }
    }

    /** Longer passwords are refused before hashing, whatever the policy says, so nobody can make hashing slow. */
    static final int MAX_PASSWORD_LENGTH = 256;
    /** How often a session's last-seen time is written. */
    private static final long TOUCH_MILLIS = 5 * 60_000;
    private static final String WRONG = "Wrong name or password.";
    private static final String RESET_GONE = "This reset link is invalid or expired. Ask an administrator for a new one.";
    private static final String INVITE_GONE = "This invite link isn't valid any more. Ask for a new one.";
    private static final String SIGNED_OUT = "Sign in first.";
    private static final String NO_CONNECTION = "No connection is waiting with that code. Codes only work while "
            + "the game shows them, and only for your own account.";

    private final Supplier<Settings> settings;
    private final AccountStore store;
    private final PasswordHasher hasher;
    private final NameGuard names;
    private final Lockouts lockouts;
    private final Connections connections;
    private final AccountRenamer renamer;
    final Passkeys passkeys;

    public WebAccounts(Supplier<Settings> settings, AccountStore store, PasswordHasher hasher, NameGuard names,
                       Lockouts lockouts, Connections connections) {
        this.settings = settings;
        this.store = store;
        this.hasher = hasher;
        this.names = names;
        this.lockouts = lockouts;
        this.connections = connections;
        passkeys = new Passkeys(store);
        this.renamer = new AccountRenamer(store, names);
    }

    Outcome pending(WebSession session, InetAddress client) {
        if (session == null) return Outcome.error(401, SIGNED_OUT);
        var found = connections.pending(session.account());
        if (found.isPresent()) {
            var pending = found.get();
            Outcome preview = approval(session, pending.code(), client);
            if (preview.ok()) {
                var data = new LinkedHashMap<>(preview.data());
                data.put("code", pending.code());
                data.put("server", pending.server());
                return Outcome.ok(preview.message(), data);
            }
        }
        return Outcome.ok("No pending requests.", Map.of());
    }

    Outcome credentials(WebSession session) throws StoreException {
        if (session == null) return Outcome.error(401, SIGNED_OUT);
        long owner = session.account().id();
        var keys = store.credentials().keys(owner).stream().map(key -> {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("id", java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(key.id()));
            item.put("label", key.label());
            item.put("created", key.created());
            item.put("lastUsed", key.lastUsed());
            return item;
        }).toList();
        return Outcome.ok("Account security.", Map.of("keys", keys, "remaining", store.credentials().remaining(owner)));
    }

    enum Edit { ENROLL, REMOVE, GENERATE, DISABLE }

    Outcome edit(WebSession session, Edit edit, String password, String value, InetAddress client, long now)
            throws StoreException {
        if (session == null) return Outcome.error(401, SIGNED_OUT);
        var account = session.account();
        var checked = check(account.username(), password, client, now);
        if (checked.error != null) return checked.error;
        if (checked.account.id() != account.id() || checked.account.authVersion() != account.authVersion()) {
            return Outcome.error(409, SIGNED_OUT);
        }
        return switch (edit) {
            case ENROLL -> passkeys.enroll(session, value, settings.get().web().publicUrl(), now);
            case REMOVE -> {
                if (value == null || !value.matches("[A-Za-z0-9_-]{1,1366}") || value.length() % 4 == 1) {
                    yield Outcome.error("Select a passkey.");
                }
                yield store.credentials().remove(session, java.util.Base64.getUrlDecoder().decode(value))
                        ? Outcome.ok("Passkey removed.", Map.of()) : Outcome.error(404, "Passkey unavailable.");
            }
            case GENERATE, DISABLE -> {
                List<String> codes = java.util.stream.Stream.generate(InviteTokens::generate)
                        .limit(edit == Edit.GENERATE ? 10 : 0).toList();
                if (!store.credentials().replaceCodes(session, codes.stream().map(InviteTokens::hash).toList())) {
                    yield Outcome.error(409, SIGNED_OUT);
                }
                yield Outcome.ok(codes.isEmpty() ? "Recovery codes disabled." : "Save these codes now.",
                        Map.of("codes", codes));
            }
        };
    }

    Outcome passkeyLogin(String request, String json, boolean remember, InetAddress client, String agent, long now)
            throws StoreException {
        var use = passkeys.verify(request, json, settings.get().web().publicUrl(), now);
        Outcome refused = Outcome.error(401, "Passkey sign-in failed. Try again or use your password.");
        if (use.isEmpty()) return refused;
        Account account = store.findById(use.get().key().accountId()).orElse(null);
        if (account == null || account.status() != Account.Status.ACTIVE) return refused;
        var data = account(account, now);
        var session = startSession(account, remember, text(client), agent, now, use.get());
        return session == null ? refused : Outcome.ok("Signed in.", data).withSession(session);
    }

    boolean ready() {
        return store.migrated();
    }

    /** Whether an invite link can still be used, and how much of it is left. */
    public Outcome invite(String token, long now) throws StoreException {
        Optional<Invite> invite = usableInvite(token, now);
        if (invite.isEmpty()) {
            return Outcome.error(404, INVITE_GONE);
        }
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("usesLeft", invite.get().usesLeft());
        data.put("username", invite.get().options().username());
        data.put("expiresAt", invite.get().expiresAt());
        return Outcome.ok("This invite link is valid.", data);
    }

    /** Creates an account from an invite link and signs this browser in to it. */
    public Outcome signup(String token, String username, String password, boolean remember, InetAddress client,
                          String userAgent, long now) throws StoreException {
        var invite = usableInvite(token, now);
        if (invite.isEmpty()) return Outcome.error(404, INVITE_GONE);
        String required = invite.get().options().username();
        if (required != null && !required.equals(username)) {
            return Outcome.error("Use the name on your invite, including its capitalisation.");
        }
        if (!Usernames.valid(username)) {
            return Outcome.error("Names are 3 to 16 letters, digits and underscores.");
        }
        String problem = passwordProblem(username, password);
        if (problem != null) {
            return Outcome.error(problem);
        }
        if (store.find(Usernames.key(username)).isPresent()) {
            return Outcome.error("That name is taken.");
        }
        // Always checked: a name a Minecraft account has, or that a premium player has used here, is never given out.
        switch (names.check(username, now)) {
            case PREMIUM -> {
                return Outcome.error("That name belongs to a Minecraft account, so it can't be used here. "
                        + "Pick another name.");
            }
            case UNKNOWN -> {
                return Outcome.error(503, "Couldn't check the name with Mojang. Try again in a minute.");
            }
            case FREE -> {
            }
        }
        String address = text(client);
        String hash = hasher.hash(password);
        return switch (store.create(username, hash, address, InviteTokens.hash(token), now, network(client))) {
            case CREATED -> {
                Account account = store.find(Usernames.key(username)).orElseThrow(
                        () -> new StoreException("The new account disappeared", null));
                if (!account.passwordHash().equals(hash) || account.authVersion() != 0) {
                    yield Outcome.error(409, "Account changed. Please sign in again.");
                }
                yield Outcome.ok("Account created.", account(account, now))
                        .withSession(startSession(account, remember, address, userAgent, now));
            }
            case NAME_TAKEN -> Outcome.error("That name is taken.");
            case NETWORK_LIMIT -> Outcome.error(403, "This network has used all its sign-ups for this invite.");
            case INVITE_INVALID -> Outcome.error(404, INVITE_GONE);
        };
    }

    /** Signs this browser in with a name and password. */
    public Outcome signIn(String username, String password, boolean remember, InetAddress client, String userAgent,
                          long now) throws StoreException {
        Checked checked = check(username, password, client, now);
        if (checked.error != null) {
            Account target = checked.account;
            Audit.record(store, target == null ? null : target.id(), "web", target == null ? "-" : target.username(),
                    Audit.Action.SIGNIN, checked.error.status(), text(client), now);
            return checked.error;
        }
        return Outcome.ok("Signed in.", account(checked.account, now))
                .withSession(startSession(checked.account, remember, text(client), userAgent, now));
    }

    /**
     * The account a session cookie signs in to, if the session is unexpired and the account is still active. A
     * session of a disabled or deleted account is ended.
     */
    public Optional<WebSession> resolve(String token, long now) throws StoreException {
        if (!InviteTokens.wellFormed(token)) {
            return Optional.empty();
        }
        Optional<WebSession> found = store.findWebSession(InviteTokens.hash(token), now);
        if (found.isEmpty()) {
            return Optional.empty();
        }
        WebSession session = found.get();
        if (session.account().status() != Account.Status.ACTIVE) {
            store.endWebSession(session.id());
            return Optional.empty();
        }
        if (now - session.lastSeenAt() > TOUCH_MILLIS) {
            store.touchWebSession(session.id(), session.expiresAt(), now);
        }
        return found;
    }

    /** Who the browser is signed in as. */
    public Outcome current(WebSession session, long now) throws StoreException {
        if (session == null) {
            return Outcome.error(401, SIGNED_OUT);
        }
        Map<String, Object> data = account(session.account(), now);
        data.put("signedInAt", session.createdAt());
        data.put("expiresAt", session.expiresAt());
        data.put("persistent", session.persistent());
        return Outcome.ok("Signed in.", data);
    }

    /** Persist only known action names and identities established by the server. */
    void audit(WebSession session, Outcome result, Audit.Action action, InetAddress client, long now) {
        if (action == Audit.Action.SIGNIN && !result.ok()) {
            return; // Failed attempts are attributed while verifying the submitted account.
        }
        Long id = null;
        String subject = "-";
        if (result.session() != null) {
            id = result.session().accountId();
            subject = (String) result.data().get("username");
        } else if (session != null && action != Audit.Action.SIGNUP && action != Audit.Action.PASSKEY_SIGNIN) {
            id = session.account().id();
            subject = session.account().username();
            if (action == Audit.Action.RENAME && result.ok()) {
                subject += " -> " + result.data().get("username");
            }
        }
        Audit.record(store, id, "web", subject, action, result.status(), text(client), now);
    }

    public Outcome sessions(WebSession session, long now) throws StoreException {
        if (session == null) {
            return Outcome.error(401, SIGNED_OUT).signingOut();
        }
        Account account = session.account();
        var join = settings.get().join();
        var prefix = join.prefix();
        var entries = store.access(account.id(), prefix, now).stream().map(entry -> {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("kind", entry.kind().name().toLowerCase(java.util.Locale.ROOT));
            row.put("id", Long.toString(entry.id()));
            row.put("created", entry.created());
            row.put("expires", entry.expires());
            row.put("address", entry.address());
            if (entry.kind() == AccessKind.BROWSER) {
                row.put("current", entry.id() == session.id());
                row.put("lastSeen", entry.lastSeen());
                row.put("persistent", entry.persistent());
                row.put("device", device(entry.userAgent()));
            }
            return row;
        }).toList();
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("entries", entries);
        data.put("game", connections.game(account.playerId(), account.id()).orElse(null));
        return Outcome.ok("Active sessions.", data);
    }

    private static String device(String agent) {
        if (agent == null) {
            return "Browser";
        }
        String browser = agent.contains("Edg/") ? "Edge" : agent.contains("Firefox/") || agent.contains("FxiOS/")
                ? "Firefox" : agent.contains("Chrome/") || agent.contains("CriOS/") ? "Chrome"
                : agent.contains("Safari/") ? "Safari" : "Browser";
        for (String platform : List.of("iPhone", "iPad", "Android", "Windows", "Macintosh", "Linux")) {
            if (agent.contains(platform)) {
                return browser + " on " + (platform.equals("Macintosh") ? "Mac" : platform);
            }
        }
        return browser;
    }

    public Outcome revoke(WebSession session, String kind, String id, long now) throws StoreException {
        if (session == null) {
            return Outcome.error(401, SIGNED_OUT).signingOut();
        }
        Account account = session.account();
        if ("game".equals(kind)) {
            return connections.disconnect(account.playerId(), account.id(), id)
                    ? Outcome.ok("Game disconnected.", Map.of()) : Outcome.error(404, "That game has ended.");
        }
        AccessKind type = switch (kind == null ? "" : kind) {
            case "browser" -> AccessKind.BROWSER;
            case "network" -> AccessKind.NETWORK;
            case "grant" -> AccessKind.GRANT;
            default -> null;
        };
        long target = positiveId(id);
        if (type == null || target == 0) {
            return Outcome.error("Choose a valid session.");
        }
        if (!store.revokeOne(account.id(), type, target, settings.get().join().prefix(), now)) {
            return Outcome.error(404, "That session is no longer active.");
        }
        Outcome result = Outcome.ok(switch (type) {
            case BROWSER -> "Browser signed out.";
            case NETWORK -> "Network forgotten.";
            case GRANT -> "Join pass cancelled.";
        }, Map.of());
        return type == AccessKind.BROWSER && target == session.id() ? result.signingOut() : result;
    }

    private static long positiveId(String value) {
        try {
            return value != null && value.matches("[1-9][0-9]{0,18}") ? Long.parseLong(value) : 0;
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    public Outcome history(WebSession session, String cursor, long now) throws StoreException {
        if (session == null) {
            return Outcome.error(401, SIGNED_OUT).signingOut();
        }
        long before = cursor == null ? Long.MAX_VALUE : positiveId(cursor);
        if (before == 0) {
            return Outcome.error("Invalid history cursor.");
        }
        var retention = settings.get().auditRetention();
        var page = store.audit(session.account().id(), now - retention.toMillis(), before, 21);
        var events = page.stream().limit(20).map(event -> Map.of(
                "id", Long.toString(event.id()), "time", event.time(), "action", event.action(),
                "status", event.status(), "address", event.address() == null ? "" : event.address())).toList();
        return Outcome.ok("Login history.", Map.of("events", events, "days", retention.toDays(),
                "more", page.size() > 20));
    }

    public Outcome signOut(WebSession session) throws StoreException {
        if (session != null) {
            store.endWebSession(session.id());
        }
        return Outcome.ok("Signed out.", Map.of()).signingOut();
    }

    /** Signs every browser out of the account, this one included. */
    public Outcome signOutEverywhere(WebSession session) throws StoreException {
        if (session == null) {
            return Outcome.error(401, SIGNED_OUT).signingOut();
        }
        AccountStore.Revoked revoked = store.revokeAccess(session.account().id());
        connections.revoked(session.account().playerId());
        int count = revoked.browsers();
        int forgotten = revoked.remembered();
        return Outcome.ok("Signed out of " + count + (count == 1 ? " browser" : " browsers")
                        + (forgotten > 0 ? ". Your next join will need approval again." : "."), Map.of())
                .signingOut();
    }

    /** Authorizes the visitor's address for one join. */
    public Outcome authorize(WebSession session, InetAddress client, long now) throws StoreException {
        if (session == null) {
            return Outcome.error(401, SIGNED_OUT);
        }
        Settings config = settings.get();
        Settings.Join join = config.join();
        String host = config.hostnames().iterator().next();
        if (!join.requireWebGrant()) {
            return Outcome.error(409, "This server doesn't need join authorization. Connect to " + host + ".");
        }
        Account account = session.account();
        Outcome blocked = nameBlocked(account, now);
        if (blocked != null) {
            return blocked;
        }
        byte[] address = AddressPrefix.canonical(client);
        long expiresAt = now + join.grantLifetime().toMillis();
        store.createGrant(account.id(), account.authVersion(), address, expiresAt, now);
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("username", account.username());
        data.put("address", AddressPrefix.fromBytes(address).getHostAddress());
        data.put("host", host);
        data.put("expiresAt", expiresAt);
        data.put("loginMethods", methods(join));
        return Outcome.ok("Authorized. Join " + host + " as " + account.username() + " within "
                + join.grantLifetime().toMinutes() + " minutes. It works for one connection.", data);
    }

    /** Describes the connection waiting with this code, if it belongs to the signed-in account. */
    public Outcome approval(WebSession session, String code, InetAddress client) {
        if (session == null) {
            return Outcome.error(401, SIGNED_OUT);
        }
        Optional<Connections.Waiting> waiting = waitingFor(session, code);
        if (waiting.isEmpty()) {
            return Outcome.error(404, NO_CONNECTION);
        }
        Connections.Waiting connection = waiting.get();
        Settings.Join join = settings.get().join();
        AddressPrefix prefix = join.prefix();
        boolean sameNetwork = prefix.matches(connection.address(), AddressPrefix.canonical(client));
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("username", connection.username());
        data.put("address", AddressPrefix.fromBytes(connection.address()).getHostAddress());
        data.put("browserAddress", text(client));
        data.put("sameNetwork", sameNetwork);
        data.put("requireSameNetwork", join.approvalSameNetwork());
        data.put("joinedAt", connection.joinedAt());
        data.put("expiresAt", connection.expiresAt());
        return Outcome.ok("A connection is waiting.", data);
    }

    /** Approves or denies the connection waiting with this code. */
    public Outcome decide(WebSession session, String code, boolean approve, InetAddress client) {
        if (session == null) {
            return Outcome.error(401, SIGNED_OUT);
        }
        Optional<Connections.Waiting> waiting = waitingFor(session, code);
        if (waiting.isEmpty()) {
            return Outcome.error(404, NO_CONNECTION);
        }
        long accountId = session.account().id();
        if (!approve) {
            return connections.deny(code, accountId)
                    ? Outcome.ok("Denied. That connection was disconnected.", Map.of())
                    : Outcome.error(404, NO_CONNECTION);
        }
        Settings.Join join = settings.get().join();
        AddressPrefix prefix = join.prefix();
        if (join.approvalSameNetwork()
                && !prefix.matches(waiting.get().address(), AddressPrefix.canonical(client))) {
            return Outcome.error(403, "Approve from the same network your game connects from. This browser is on "
                    + text(client) + "; the game is on "
                    + AddressPrefix.fromBytes(waiting.get().address()).getHostAddress() + ".");
        }
        return connections.approve(code, accountId)
                ? Outcome.ok("Approved. You can play now.", Map.of("username", session.account().username()))
                : Outcome.error(404, NO_CONNECTION);
    }

    private Optional<Account> resetAccount(String token, long now) throws StoreException {
        return InviteTokens.wellFormed(token) ? store.findReset(InviteTokens.hash(token), now) : Optional.empty();
    }

    public Outcome resetLink(String token, long now) throws StoreException {
        return resetAccount(token, now)
                .map(account -> Outcome.ok("Choose a new password.", Map.of("username", account.username())))
                .orElseGet(() -> Outcome.error(410, RESET_GONE));
    }

    public Outcome resetPassword(WebSession session, String token, String password, InetAddress client, long now)
            throws StoreException {
        return reset(session, token, password, client, now, false);
    }

    Outcome reset(WebSession session, String token, String password, InetAddress client, long now, boolean recovery)
            throws StoreException {
        String gone = recovery ? "That recovery code is invalid or has already been used." : RESET_GONE;
        if (!InviteTokens.wellFormed(token)) return Outcome.error(410, gone);
        String hash = InviteTokens.hash(token);
        Account account = (recovery ? store.credentials().recoveryOwner(hash) : store.findReset(hash, now)).orElse(null);
        if (account == null) return Outcome.error(410, gone);
        String problem = passwordProblem(account.username(), password);
        if (problem != null) {
            return Outcome.error(problem);
        }
        String updated = hasher.hash(password);
        boolean changed = recovery ? store.redeemRecovery(account, hash, updated) : store.redeemReset(account, hash, updated);
        if (!changed) return Outcome.error(410, gone);
        lockouts.succeed(Usernames.key(account.username()), network(client));
        connections.revoked(account.playerId());
        Audit.record(store, account.id(), "web", account.username(),
                recovery ? Audit.Action.RECOVERY_RESET : Audit.Action.PASSWORD_RESET, 200, text(client), now);
        boolean sameAccount = session != null && session.account().id() == account.id();
        Outcome result = Outcome.ok("Password reset. Sign in again with your new password.",
                Map.of("signedOut", sameAccount));
        return sameAccount ? result.signingOut() : result;
    }

    /** Changes the password after checking the current one, and signs every other browser out. */
    public Outcome changePassword(WebSession session, String current, String next, InetAddress client, long now)
            throws StoreException {
        if (session == null) {
            return Outcome.error(401, SIGNED_OUT);
        }
        Checked checked = check(session.account().username(), current, client, now);
        if (checked.error != null) {
            return checked.error.status() == 401
                    ? Outcome.error(401, "Your current password is wrong.") : checked.error;
        }
        String problem = passwordProblem(checked.account.username(), next);
        if (problem != null) {
            return Outcome.error(problem);
        }
        if (checked.account.id() != session.account().id()) {
            return Outcome.error(401, SIGNED_OUT).signingOut();
        }
        AccountStore.Revoked revoked = store.changePassword(checked.account.id(), hasher.hash(next),
                session.account().authVersion(), session.id());
        if (revoked == null) {
            return Outcome.error(401, SIGNED_OUT).signingOut();
        }
        connections.revoked(session.account().playerId());
        int others = revoked.browsers();
        return Outcome.ok("Password changed. Join authorizations and remembered logins from before the change no "
                + "longer work"
                + (others > 0 ? ", and " + others + (others == 1 ? " other browser was" : " other browsers were")
                + " signed out." : "."), Map.of());
    }

    /**
     * Gives the account a new name after checking its password. Whether players may do this is up to the
     * {@code renames} setting; the account keeps its player id, so the player keeps their data.
     */
    public Outcome rename(WebSession session, String username, String password, InetAddress client, long now)
            throws StoreException {
        if (session == null) {
            return Outcome.error(401, SIGNED_OUT);
        }
        Account account = session.account();
        String refused = renameRefused(account, now);
        if (refused != null) {
            return Outcome.error(refused.startsWith("Couldn't") ? 503 : 403, refused);
        }
        Checked checked = check(account.username(), password, client, now);
        if (checked.error != null) {
            return checked.error.status() == 401
                    ? Outcome.error(401, "Your password is wrong.") : checked.error;
        }
        if (checked.account.id() != account.id() || checked.account.authVersion() != account.authVersion()
                || !checked.account.username().equals(account.username())) {
            return Outcome.error(401, SIGNED_OUT).signingOut();
        }
        String old = checked.account.username();
        AccountRenamer.Result result = renamer.rename(checked.account, username == null ? "" : username, now);
        if (!result.ok()) {
            return Outcome.error(result.status(), result.message());
        }
        connections.renamed(result.account().playerId(), result.account().username());
        return Outcome.ok("Your account is now called " + result.account().username() + ". Join with that name; "
                + "you keep everything you had as " + old + ".", account(result.account(), now));
    }

    /** Why the player can't rename the account themselves, or null when they can. */
    private String renameRefused(Account account, long now) throws StoreException {
        return switch (settings.get().renames()) {
            case NEVER -> "Only an administrator can change your name.";
            case ALWAYS -> null;
            case WHEN_TAKEN -> switch (names.check(account.username(), now)) {
                case PREMIUM -> null;
                case UNKNOWN -> "Couldn't check your name with Mojang. Try again in a minute.";
                case FREE -> "You can only change your name once a Minecraft account takes it.";
            };
        };
    }

    private Optional<Connections.Waiting> waitingFor(WebSession session, String code) {
        if (!settings.get().join().allows(Settings.LoginMethod.BROWSER)) {
            return Optional.empty();
        }
        return connections.waiting(code).filter(waiting -> waiting.accountId() == session.account().id());
    }

    /** Why the account can't join because of its name, or null when it can. */
    private Outcome nameBlocked(Account account, long now) throws StoreException {
        return switch (names.check(account.username(), now)) {
            case PREMIUM -> Outcome.error(409, "A Minecraft account uses the name " + account.username()
                    + " now, so you can't join under it. "
                    + (settings.get().renames() == Settings.Renames.NEVER ? "Ask an administrator for a new name."
                    : "Choose a new name to keep playing; you keep everything you had."));
            case UNKNOWN -> Outcome.error(503, "Couldn't check your name with Mojang. Try again in a minute.");
            case FREE -> null;
        };
    }

    private NewSession startSession(Account account, boolean remember, String address, String userAgent, long now)
            throws StoreException {
        return startSession(account, remember, address, userAgent, now, null);
    }

    private NewSession startSession(Account account, boolean remember, String address, String userAgent, long now,
                                    Credentials.Use use) throws StoreException {
        Settings.Web web = settings.get().web();
        String token = InviteTokens.generate();
        long expiresAt = now + (remember ? web.rememberFor() : web.sessionFor()).toMillis();
        if (store.createWebSession(InviteTokens.hash(token), account.id(), account.authVersion(), expiresAt, remember,
                address, userAgent, now, use) == 0) return null;
        return new NewSession(token, remember, expiresAt, account.id());
    }

    private Map<String, Object> account(Account account, long now) throws StoreException {
        // Taken: a Minecraft account has the name, so this account can't join under it until it is renamed.
        boolean taken = names.check(account.username(), now) == PremiumNames.Answer.PREMIUM;
        Settings.Renames renames = settings.get().renames();
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("username", account.username());
        data.put("createdAt", account.createdAt());
        data.put("lastLoginAt", account.lastLoginAt());
        data.put("nameTaken", taken);
        data.put("canRename", renames == Settings.Renames.ALWAYS || renames == Settings.Renames.WHEN_TAKEN && taken);
        return data;
    }

    static List<String> methods(Settings.Join join) {
        return join.loginMethods().stream().sorted().map(method -> method.name().toLowerCase(java.util.Locale.ROOT)).toList();
    }

    private Optional<Invite> usableInvite(String token, long now) throws StoreException {
        if (!InviteTokens.wellFormed(token)) {
            return Optional.empty();
        }
        return store.findInvite(InviteTokens.hash(token)).filter(invite -> invite.usable(now));
    }

    private static String text(InetAddress client) {
        return AddressPrefix.fromBytes(AddressPrefix.canonical(client)).getHostAddress();
    }

    private String network(InetAddress client) {
        Settings.Join join = settings.get().join();
        return join.prefix().key(AddressPrefix.canonical(client));
    }

    private record Checked(Account account, Outcome error) {
    }

    /** Verifies a name and password for an active account, counting failures toward the lockout. */
    private Checked check(String username, String password, InetAddress client, long now) throws StoreException {
        if (!Usernames.valid(username) || password == null || password.isEmpty()
                || password.codePointCount(0, password.length()) > MAX_PASSWORD_LENGTH) {
            return new Checked(null, Outcome.error(401, WRONG));
        }
        String key = Usernames.key(username);
        String network = network(client);
        long locked = lockouts.remaining(key, network, now);
        if (locked > 0) {
            return new Checked(store.find(key).orElse(null), Outcome.error(429, "Too many wrong passwords from your network. Try again in "
                    + Math.max(1, (locked + 59_999) / 60_000) + " minutes."));
        }
        Optional<Account> found = store.find(key);
        boolean correct;
        if (found.isPresent()) {
            correct = hasher.verify(password, found.get().passwordHash());
        } else {
            hasher.verifyDecoy(password);
            correct = false;
        }
        if (!correct) {
            lockouts.fail(key, network, now);
            return new Checked(found.orElse(null), Outcome.error(401, WRONG));
        }
        lockouts.succeed(key, network);
        Account account = found.get();
        if (account.status() == Account.Status.ACTIVE && hasher.needsRehash(account.passwordHash())
                && !store.rehash(account, hasher.upgradedHash(password, account.passwordHash()))) {
            return new Checked(null, Outcome.error(409, "Account changed. Please sign in again."));
        }
        return switch (account.status()) {
            case ACTIVE -> new Checked(account, null);
            case DISABLED -> new Checked(account, Outcome.error(403, "This account is disabled."));
        };
    }

    /** The first rule of the password policy that {@code password} breaks, or null when it meets them all. */
    String passwordProblem(String username, String password) {
        if (password != null && password.codePointCount(0, password.length()) > MAX_PASSWORD_LENGTH) {
            return "That password is too long.";
        }
        PasswordPolicy policy = settings.get().passwordPolicy();
        List<String> problems = policy.problems(username, password);
        return problems.isEmpty() ? null : "Your password needs: " + String.join("; ", problems).toLowerCase() + ".";
    }
}
