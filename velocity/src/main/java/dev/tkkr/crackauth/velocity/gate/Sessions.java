package dev.tkkr.crackauth.velocity.gate;

import dev.tkkr.crackauth.common.Usernames;
import dev.tkkr.crackauth.velocity.storage.Account;

import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/** Connections CrackAuth let skip Mojang authentication, from the gate's decision until they disconnect. */
public final class Sessions {
    /** How long a gate decision waits for Velocity to finish the login it allowed. */
    private static final long PENDING_MILLIS = 30_000;

    private record Pending(Account account, byte[] address, String network, boolean remembered, long expiresAt) {
    }

    /**
     * Letters for approval codes: consonants only, so a code never spells a word, and none that are easy to misread.
     * Eight of them give 20^8 (about 2.6 * 10^10) codes, and a code only works for a browser signed in to its account.
     */
    private static final String CODE_LETTERS = "BCDFGHJKLMNPQRSTVWXZ";
    static final int CODE_LENGTH = 8;
    private static final SecureRandom RANDOM = new SecureRandom();

    /** A connected offline-mode player's CrackAuth state. */
    public static final class Session {
        private final UUID player;
        private final String code;
        private final long joinedAt;
        private final long accountId;
        private final long authVersion;
        private final String username;
        private final byte[] address;
        private final String network;
        private final boolean remembered;
        private final AtomicBoolean greeted = new AtomicBoolean();
        private volatile boolean authenticated;
        private final AtomicInteger failures = new AtomicInteger();
        private final AtomicBoolean checking = new AtomicBoolean();
        private volatile long promptedAt;

        Session(UUID player, String code, long joinedAt, long accountId, long authVersion, String username, byte[] address,
                String network, boolean remembered) {
            this.player = player;
            this.code = code;
            this.joinedAt = joinedAt;
            this.accountId = accountId;
            this.authVersion = authVersion;
            this.username = username;
            this.address = address.clone();
            this.network = network;
            this.remembered = remembered;
        }

        /** Whether this connection skipped the login in game because the account logged in from its network lately. */
        public boolean remembered() {
            return remembered;
        }

        /** True the first time it's called: for telling a remembered player once why they could skip the login. */
        public boolean greet() {
            return greeted.compareAndSet(false, true);
        }

        public UUID player() {
            return player;
        }

        /** The code that approves this connection on the website, without the dash. */
        public String code() {
            return code;
        }

        /** The code as players see it: {@code BCDF-GHJK}. */
        public String displayCode() {
            return code.substring(0, CODE_LENGTH / 2) + "-" + code.substring(CODE_LENGTH / 2);
        }

        public long joinedAt() {
            return joinedAt;
        }

        public long authVersion() {
            return authVersion;
        }

        public long accountId() {
            return accountId;
        }

        public boolean matches(Account account) {
            return account.id() == accountId && account.playerId().equals(player)
                    && account.status() == Account.Status.ACTIVE && account.username().equals(username)
                    && account.authVersion() == authVersion;
        }

        public String username() {
            return username;
        }

        public String key() {
            return Usernames.key(username);
        }

        public byte[] address() {
            return address.clone();
        }

        public String network() {
            return network;
        }

        public boolean authenticated() {
            return authenticated;
        }

        public void authenticate() {
            authenticated = true;
        }

        /** Counts a wrong password in this session and returns the total. */
        public int fail() {
            return failures.incrementAndGet();
        }

        /** Starts a password check, or returns false if one is already running for this session. */
        public boolean beginCheck() {
            return checking.compareAndSet(false, true);
        }

        public void endCheck() {
            checking.set(false);
        }

        /** Whether to show the login instructions again: at most every ten seconds. */
        public boolean prompt(long now) {
            if (now - promptedAt < 10_000) {
                return false;
            }
            promptedAt = now;
            return true;
        }
    }

    private final Map<String, Pending> pending = new ConcurrentHashMap<>();
    private final Map<UUID, Session> sessions = new ConcurrentHashMap<>();
    private final Map<String, Session> codes = new ConcurrentHashMap<>();

    /** Remembers that the gate let {@code account} skip authentication from {@code address}. */
    public void expect(Account account, byte[] address, String network, long now) {
        expect(account, address, network, false, now);
    }

    /**
     * Remembers that the gate let {@code account} skip authentication from {@code address}, and with
     * {@code remembered} the login in game too, because the account logged in from that network lately.
     */
    public void expect(Account account, byte[] address, String network, boolean remembered, long now) {
        pending.values().removeIf(entry -> entry.expiresAt <= now);
        pending.put(Usernames.key(account.username()),
                new Pending(account, address.clone(), network, remembered, now + PENDING_MILLIS));
    }

    /**
     * The player id the gate's decision for {@code username} plays under, while the decision is waiting. The proxy
     * gives the player this id instead of one calculated from the name, so a renamed account keeps its data.
     */
    public Optional<UUID> expectedId(String username, long now) {
        Pending expected = pending.get(Usernames.key(username));
        if (expected == null || expected.expiresAt <= now || !expected.account.username().equals(username)) {
            return Optional.empty();
        }
        return Optional.of(expected.account.playerId());
    }

    /**
     * Turns the gate's decision for {@code username} into a session for the logged-in player. Returns empty if the
     * gate did not let this name in from this address, so an offline-mode login some other plugin allowed is refused.
     * The session starts logged in when {@code authenticated} is true or the gate found a remembered login.
     */
    public Optional<Session> start(UUID player, String username, byte[] address, boolean authenticated, long now) {
        Pending expected = pending.remove(Usernames.key(username));
        if (expected == null || expected.expiresAt <= now || !expected.account.username().equals(username)
                || !expected.account.playerId().equals(player) || !Arrays.equals(expected.address, address)) {
            return Optional.empty();
        }
        String code;
        Session session;
        boolean remembered = expected.remembered && !authenticated;
        do {
            code = newCode();
            session = new Session(player, code, now, expected.account.id(), expected.account.authVersion(),
                    username, address, expected.network, remembered);
        } while (codes.putIfAbsent(code, session) != null);
        if (authenticated || remembered) {
            session.authenticate();
            codes.remove(code);
        }
        if (sessions.putIfAbsent(player, session) != null) {
            codes.remove(code, session);
            return Optional.empty();
        }
        return Optional.of(session);
    }

    /** The connection still waiting for approval with this code, typed with or without the dash, in any case. */
    public Optional<Session> byCode(String typed) {
        String code = normalizeCode(typed);
        if (code == null) {
            return Optional.empty();
        }
        Session session = codes.get(code);
        if (session == null || session.authenticated() || sessions.get(session.player) != session) {
            return Optional.empty();
        }
        return Optional.of(session);
    }

    /** Marks a session logged in, however it happened, so its code stops working. */
    public boolean authenticated(Session session) {
        synchronized (session) {
            if (session.authenticated() || sessions.get(session.player) != session) {
                return false;
            }
            session.authenticate();
            codes.remove(session.code, session);
            return true;
        }
    }

    /** The code without separators, upper case, or null when it can't be a code. */
    public static String normalizeCode(String typed) {
        if (typed == null || typed.length() > 32) {
            return null;
        }
        String code = typed.replaceAll("[\\s-]", "").toUpperCase(Locale.ROOT);
        if (code.length() != CODE_LENGTH) {
            return null;
        }
        for (int i = 0; i < code.length(); i++) {
            if (CODE_LETTERS.indexOf(code.charAt(i)) < 0) {
                return null;
            }
        }
        return code;
    }

    private static String newCode() {
        StringBuilder code = new StringBuilder(CODE_LENGTH);
        for (int i = 0; i < CODE_LENGTH; i++) {
            code.append(CODE_LETTERS.charAt(RANDOM.nextInt(CODE_LETTERS.length())));
        }
        return code.toString();
    }

    public Optional<Session> get(UUID player) {
        return Optional.ofNullable(sessions.get(player));
    }

    public void end(Session session) {
        if (sessions.remove(session.player, session)) {
            codes.remove(session.code, session);
        }
    }

    /** Whether the player has a session that still has to log in. Players without a session are not locked by this. */
    public boolean locked(UUID player) {
        Session session = sessions.get(player);
        return session != null && !session.authenticated();
    }
}
