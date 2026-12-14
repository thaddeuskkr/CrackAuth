package dev.tkkr.crackauth.velocity.gate;

import dev.tkkr.crackauth.common.Usernames;
import dev.tkkr.crackauth.velocity.config.Settings;
import dev.tkkr.crackauth.velocity.mojang.NameGuard;
import dev.tkkr.crackauth.velocity.security.AddressPrefix;
import dev.tkkr.crackauth.velocity.security.Lockouts;
import dev.tkkr.crackauth.velocity.security.RateLimiter;
import dev.tkkr.crackauth.velocity.storage.Account;
import dev.tkkr.crackauth.velocity.storage.AccountStore;
import dev.tkkr.crackauth.velocity.storage.StoreException;

import java.net.InetAddress;
import java.util.Map;
import java.util.Optional;
import java.util.function.Supplier;

/**
 * Decides, before Mojang authentication, whether a connection may skip it.
 *
 * <p>Premium players are never affected: on a hostname that isn't cracked CrackAuth does nothing, and on a cracked
 * hostname any name that belongs to a Minecraft account, or that a premium player has used on this proxy, is sent to
 * Mojang authentication as usual. Only someone who owns that Minecraft account can pass it. When Mojang can't be
 * asked, a registered name is refused rather than let in, and an unregistered one goes to Mojang.
 *
 * <p>Only a connection through a cracked hostname that names an active account whose name is free, with the exact
 * case, from an address that isn't locked out, and (when required) holding a join grant for its address, may skip
 * authentication. Blocks on the database and on Mojang; run it off Velocity's event threads.
 */
public final class JoinGate {
    /** What to do with a connection. */
    public sealed interface Decision permits Ignore, Authenticate, Offline, Deny {
    }

    /** Not a cracked hostname: CrackAuth has nothing to say. */
    public record Ignore() implements Decision {
    }

    /** Mojang should authenticate this connection as usual. */
    public record Authenticate(String reason) implements Decision {
    }

    /** Skip Mojang authentication for this account. */
    /** Let the player skip Mojang authentication; {@code remembered} when they also skip the login in game. */
    public record Offline(Account account, byte[] address, String network, boolean remembered) implements Decision {
    }

    /** Refuse the connection with a message key and its placeholders. */
    public record Deny(String message, Map<String, String> placeholders) implements Decision {
        public Deny(String message) {
            this(message, Map.of());
        }
    }

    private final Supplier<Settings> settings;
    private final AccountStore store;
    private final NameGuard names;
    private final RateLimiter attempts;
    private final Lockouts lockouts;

    public JoinGate(Supplier<Settings> settings, AccountStore store, NameGuard names, RateLimiter attempts,
                    Lockouts lockouts) {
        this.settings = settings;
        this.store = store;
        this.names = names;
        this.attempts = attempts;
        this.lockouts = lockouts;
    }

    public Decision decide(String host, String username, InetAddress remote, long now) throws StoreException {
        Settings config = settings.get();
        if (!config.crackedHost(host)) {
            return new Ignore();
        }
        if (!Usernames.valid(username)) {
            // Minecraft accounts always have valid names, so this turns away no premium player.
            return new Deny("invalid-name");
        }
        Settings.Join join = config.join();
        AddressPrefix prefix = new AddressPrefix(join.ipv4Prefix(), join.ipv6Prefix());
        byte[] address = AddressPrefix.canonical(remote);
        String network = prefix.key(address);
        if (!attempts.tryAcquire(network, now)) {
            // Mojang authentication is always safe to fall back to, and costs CrackAuth nothing.
            return new Authenticate("rate-limited");
        }
        Optional<Account> found = store.find(Usernames.key(username));
        if (found.isEmpty()) {
            if (config.authenticateUnregistered()) {
                return new Authenticate("unregistered");
            }
            // A premium player using the cracked hostname still gets in, through Mojang.
            return switch (names.check(username, now)) {
                case PREMIUM, UNKNOWN -> new Authenticate("unregistered premium name");
                case FREE -> new Deny("not-registered");
            };
        }
        // Checked before anything about the account, so a premium player with a name like it is never turned away.
        switch (names.check(username, now)) {
            case PREMIUM -> {
                return new Authenticate("premium name");
            }
            case UNKNOWN -> {
                return new Deny("premium-check-failed");
            }
            case FREE -> {
            }
        }
        Account account = found.get();
        if (!account.username().equals(username)) {
            // Players join with the exact capitals they registered, so other players and plugins see one name.
            return new Deny("wrong-case", Map.of("name", account.username()));
        }
        switch (account.status()) {
            case DISABLED -> {
                return new Deny("banned");
            }
            case ACTIVE -> {
            }
        }
        long locked = lockouts.remaining(Usernames.key(account.username()), network, now);
        if (locked > 0) {
            return new Deny("locked-out", Map.of("minutes", Long.toString(minutes(locked))));
        }
        if (join.requireWebGrant() && !store.consumeGrant(account.id(), address, prefix::matches, now)) {
            return new Deny("no-grant", Map.of("minutes", Long.toString(join.grantLifetime().toMinutes())));
        }
        boolean remembered = join.remembersLogins()
                && store.loginRemembered(account.id(), address, prefix::matches, now);
        return new Offline(account, address, network, remembered);
    }

    static long minutes(long millis) {
        return Math.max(1, (millis + 59_999) / 60_000);
    }
}
