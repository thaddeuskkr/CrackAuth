package dev.tkkr.crackauth.velocity.security;

import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Counts wrong passwords per account and network, in game and on the website together, and locks that pair out after
 * too many within the lockout duration. Other networks can still log in to the account, so a stranger cannot lock its
 * owner out.
 */
public final class Lockouts {
    private record Entry(int failures, long windowStart, long lockedUntil) {
    }

    private final Map<String, Entry> entries = new ConcurrentHashMap<>();
    private final AtomicLong nextCleanup = new AtomicLong();
    private volatile int maxFailures;
    private volatile long durationMillis;

    public Lockouts(int maxFailures, Duration duration) {
        reconfigure(maxFailures, duration);
    }

    public void reconfigure(int maxFailures, Duration duration) {
        this.maxFailures = maxFailures;
        this.durationMillis = duration.toMillis();
    }

    /** Milliseconds until the pair may try again, or 0 when it is not locked out. */
    public long remaining(String account, String network, long now) {
        Entry entry = entries.get(key(account, network));
        return entry == null || entry.lockedUntil <= now ? 0 : entry.lockedUntil - now;
    }

    /** Records a wrong password and returns true when this failure locks the pair out. */
    public boolean fail(String account, String network, long now) {
        boolean[] locked = new boolean[1];
        long duration = durationMillis;
        int limit = maxFailures;
        entries.compute(key(account, network), (ignored, entry) -> {
            if (entry != null && entry.lockedUntil > now) {
                return entry;
            }
            if (entry == null || now - entry.windowStart >= duration) {
                entry = new Entry(0, now, 0);
            }
            int failures = entry.failures + 1;
            if (failures >= limit) {
                locked[0] = true;
                return new Entry(0, now, now + duration);
            }
            return new Entry(failures, entry.windowStart, 0);
        });
        long next = nextCleanup.get();
        if (now >= next && nextCleanup.compareAndSet(next, now + 60_000)) {
            entries.values().removeIf(entry -> entry.lockedUntil <= now && now - entry.windowStart >= duration);
        }
        return locked[0];
    }

    /** Forgets failures after a correct password. */
    public void succeed(String account, String network) {
        entries.remove(key(account, network));
    }

    private static String key(String account, String network) {
        return account + '\u0000' + network;
    }
}
