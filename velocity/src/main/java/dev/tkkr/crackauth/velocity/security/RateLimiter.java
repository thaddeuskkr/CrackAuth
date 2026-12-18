package dev.tkkr.crackauth.velocity.security;

import java.util.ArrayDeque;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/** Allows at most a number of events per key in a sliding one-minute window. */
public final class RateLimiter {
    private static final long WINDOW_MILLIS = 60_000;
    private final Map<String, ArrayDeque<Long>> windows = new ConcurrentHashMap<>();
    private final AtomicLong nextCleanup = new AtomicLong();
    private volatile int perMinute;

    public RateLimiter(int perMinute) {
        this.perMinute = perMinute;
    }

    public void reconfigure(int perMinute) {
        this.perMinute = perMinute;
    }

    /** Records an event for {@code key} at {@code now} and returns whether it is within the limit. */
    public boolean tryAcquire(String key, long now) {
        boolean[] allowed = new boolean[1];
        windows.compute(key, (ignored, times) -> {
            if (times == null) times = new ArrayDeque<>();
            while (!times.isEmpty() && now - times.getFirst() >= WINDOW_MILLIS) {
                times.removeFirst();
            }
            // A temporary lower limit must not discard attempts still inside this window.
            if (times.size() < perMinute) {
                times.addLast(now);
                allowed[0] = true;
            }
            return times;
        });
        long next = nextCleanup.get();
        if (now >= next && nextCleanup.compareAndSet(next, now + WINDOW_MILLIS)) {
            // Check and remove with the same per-key lock used to record attempts.
            windows.keySet().forEach(k -> windows.computeIfPresent(k, (ignored, times) ->
                    now - times.getLast() >= WINDOW_MILLIS ? null : times));
        }
        return allowed[0];
    }
}
