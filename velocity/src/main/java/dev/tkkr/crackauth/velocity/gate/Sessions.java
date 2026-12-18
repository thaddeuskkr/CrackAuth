package dev.tkkr.crackauth.velocity.gate;

import com.velocitypowered.api.proxy.Player;
import dev.tkkr.crackauth.common.Usernames;
import dev.tkkr.crackauth.velocity.config.Settings;
import dev.tkkr.crackauth.velocity.security.AddressPrefix;
import dev.tkkr.crackauth.velocity.storage.Account;

import java.net.Inet6Address;
import java.net.InetSocketAddress;
import java.security.SecureRandom;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/** Connections CrackAuth let skip Mojang authentication, from the gate's decision until they disconnect. */
public final class Sessions {
    /** How long a gate decision waits for Velocity to finish the login it allowed. */
    private static final long PENDING_MILLIS = 30_000;

    private record Join(String username, InetSocketAddress remote) {
        Join {
            // JoinGate stores IPv4-mapped IPv6 as IPv4, even if Velocity retains the mapped address.
            if (remote.getAddress() instanceof Inet6Address address) {
                byte[] canonical = AddressPrefix.canonical(address);
                if (canonical.length == 4) {
                    remote = new InetSocketAddress(AddressPrefix.fromBytes(canonical), remote.getPort());
                }
            }
        }
    }

    private record Pending(JoinGate.Offline decision, long expiresAt) {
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
        private final Player owner;
        private final UUID player;
        private final UUID connectionId = UUID.randomUUID();

        private final String code;
        private final long joinedAt;
        private final long expiresAt;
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
        private long promptedAt;

        Session(Player owner, String code, long now, JoinGate.Offline decision) {
            this.owner = owner;
            this.player = owner.getUniqueId();
            this.code = code;
            joinedAt = now;
            expiresAt = now + decision.policy().loginTimeout().toMillis();
            accountId = decision.account().id();
            authVersion = decision.account().authVersion();
            username = decision.account().username();
            address = AddressPrefix.canonical(owner.getRemoteAddress().getAddress());
            network = decision.network();
            remembered = decision.remembered();
        }

        /** Whether this connection skipped the login in game because the account logged in from its network lately. */
        public boolean remembered() {
            return remembered;
        }

        /** True the first time it's called: for telling a remembered player once why they could skip the login. */
        public boolean greet() {
            return greeted.compareAndSet(false, true);
        }

        /** Non-secret identifier for disconnecting exactly the connection shown on the website. */
        public UUID connectionId() {
            return connectionId;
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

        public long expiresAt() {
            return expiresAt;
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

        private void authenticate() {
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
        public synchronized boolean prompt(long now) {
            if (now - promptedAt < 10_000) {
                return false;
            }
            promptedAt = now;
            return true;
        }
    }

    // Simultaneous attempts for the same name can have different grants or remembered networks.
    private final AtomicLong nextCleanup = new AtomicLong();
    private final Map<Join, Pending> pending = new ConcurrentHashMap<>();
    private final Map<UUID, Session> sessions = new ConcurrentHashMap<>();
    private final Map<String, Session> codes = new ConcurrentHashMap<>();

    /** Keep the gate's policy with the decision so a reload can't combine two different login rules. */
    public void expect(JoinGate.Offline decision, int port, long now) {
        // Lookups always check expiry. Sweep abandoned attempts at most once per pending window.
        long next = nextCleanup.get();
        if (now >= next && nextCleanup.compareAndSet(next, now + PENDING_MILLIS)) {
            pending.values().removeIf(entry -> entry.expiresAt <= now);
        }
        var remote = new InetSocketAddress(AddressPrefix.fromBytes(decision.address()), port);
        pending.put(new Join(decision.account().username(), remote), new Pending(decision, now + PENDING_MILLIS));
    }

    /** A renamed account keeps its original ID. Only apply that ID to the connection the gate approved. */
    public Optional<UUID> expectedId(String username, InetSocketAddress remote, long now) {
        Pending expected = pending.get(new Join(username, remote));
        if (expected == null || expected.expiresAt <= now) {
            return Optional.empty();
        }
        return Optional.of(expected.decision.account().playerId());
    }

    /** Start the session once, binding it to this specific Velocity player even across overlapping reconnects. */
    public Optional<Session> start(Player player, Settings.Join policy, long now) {
        Pending expected = pending.remove(new Join(player.getUsername(), player.getRemoteAddress()));
        if (expected == null || expected.expiresAt <= now) {
            return Optional.empty();
        }
        JoinGate.Offline decision = expected.decision;
        if (!decision.policy().equals(policy) || !decision.account().playerId().equals(player.getUniqueId())) {
            return Optional.empty();
        }
        Session session;
        do {
            session = new Session(player, newCode(), now, decision);
        } while (codes.putIfAbsent(session.code, session) != null);
        if (!policy.requireLogin() || session.remembered()) {
            session.authenticate();
            codes.remove(session.code, session);
        }
        if (sessions.putIfAbsent(session.player, session) != null) {
            codes.remove(session.code, session);
            return Optional.empty();
        }
        return Optional.of(session);
    }

    public Optional<Session> get(Player player) {
        return get(player.getUniqueId()).filter(session -> session.owner == player);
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

    /** Browser decisions and in-game password checks compete for the same one-use code. */
    public boolean authenticated(Session session, long now) {
        if (now >= session.expiresAt || !finishChallenge(session)) return false;
        session.authenticate();
        return true;
    }

    /** A denied connection stays locked until its owning disconnect ends the session. */
    public boolean deny(Session session) {
        return finishChallenge(session);
    }

    private boolean finishChallenge(Session session) {
        return sessions.get(session.player) == session && codes.remove(session.code, session);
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
