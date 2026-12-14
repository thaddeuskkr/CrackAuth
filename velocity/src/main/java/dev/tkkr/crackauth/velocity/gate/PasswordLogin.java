package dev.tkkr.crackauth.velocity.gate;

import dev.tkkr.crackauth.velocity.config.Settings;
import dev.tkkr.crackauth.velocity.security.Lockouts;
import dev.tkkr.crackauth.velocity.security.PasswordHasher;
import dev.tkkr.crackauth.velocity.storage.Account;
import dev.tkkr.crackauth.velocity.storage.AccountStore;
import dev.tkkr.crackauth.velocity.storage.StoreException;

import java.util.Optional;
import java.util.function.Supplier;

/** Checks an in-game {@code /login} password. Blocks on the database and on hashing; run it off Velocity's threads. */
public final class PasswordLogin {
    /** The outcome of one attempt. */
    public sealed interface Result permits Success, Wrong, TooMany, LockedOut, AccountGone {
    }

    public record Success() implements Result {
    }

    /** Wrong password; the player may try {@code remaining} more times. */
    public record Wrong(int remaining) implements Result {
    }

    /** Wrong password and no attempts left, or the address is now locked out: disconnect the player. */
    public record TooMany() implements Result {
    }

    /** The address was already locked out: disconnect the player. */
    public record LockedOut(long minutes) implements Result {
    }

    /** The account was deleted, banned or changed while the player was connected: disconnect the player. */
    public record AccountGone() implements Result {
    }

    private final Supplier<Settings> settings;
    private final AccountStore store;
    private final PasswordHasher hasher;
    private final Lockouts lockouts;

    public PasswordLogin(Supplier<Settings> settings, AccountStore store, PasswordHasher hasher, Lockouts lockouts) {
        this.settings = settings;
        this.store = store;
        this.hasher = hasher;
        this.lockouts = lockouts;
    }

    public Result attempt(Sessions.Session session, String password, long now) throws StoreException {
        long locked = lockouts.remaining(session.key(), session.network(), now);
        if (locked > 0) {
            return new LockedOut(JoinGate.minutes(locked));
        }
        Optional<Account> found = store.find(session.key());
        if (found.isEmpty() || found.get().id() != session.accountId()
                || found.get().status() != Account.Status.ACTIVE) {
            return new AccountGone();
        }
        Account account = found.get();
        if (hasher.verify(password, account.passwordHash())) {
            lockouts.succeed(session.key(), session.network());
            if (hasher.needsRehash(account.passwordHash())) {
                store.setPassword(account.id(), hasher.hash(password));
            }
            return new Success();
        }
        boolean lockedOut = lockouts.fail(session.key(), session.network(), now);
        int remaining = settings.get().join().maxAttempts() - session.fail();
        return lockedOut || remaining <= 0 ? new TooMany() : new Wrong(remaining);
    }
}
