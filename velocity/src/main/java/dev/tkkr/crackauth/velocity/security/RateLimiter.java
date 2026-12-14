package dev.tkkr.crackauth.velocity.security;

import java.util.Iterator;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** Allows at most a number of events per key in a sliding one-minute window. */
public final class RateLimiter {
    private static final long WINDOW_MILLIS = 60_000;
    /** Marks a slot with no event in it. */
    private static final long EMPTY = Long.MIN_VALUE;

    private final Map<String, long[]> windows = new ConcurrentHashMap<>();
    private volatile int perMinute;

    public RateLimiter(int perMinute) {
        this.perMinute = perMinute;
    }

    public void reconfigure(int perMinute) {
        this.perMinute = perMinute;
    }

    /** Records an event for {@code key} at {@code now} and returns whether it is within the limit. */
    public boolean tryAcquire(String key, long now) {
        int limit = perMinute;
        boolean[] allowed = new boolean[1];
        windows.compute(key, (ignored, times) -> {
            long[] current = times == null || times.length != limit ? resize(times, limit) : times;
            // current holds the last `limit` event times, oldest first.
            if (current[0] != EMPTY && now - current[0] < WINDOW_MILLIS) {
                return current;
            }
            System.arraycopy(current, 1, current, 0, current.length - 1);
            current[current.length - 1] = now;
            allowed[0] = true;
            return current;
        });
        if (windows.size() > 50_000) {
            prune(now);
        }
        return allowed[0];
    }

    private static long[] resize(long[] times, int limit) {
        long[] resized = new long[limit];
        java.util.Arrays.fill(resized, EMPTY);
        if (times != null) {
            int copy = Math.min(times.length, limit);
            System.arraycopy(times, times.length - copy, resized, limit - copy, copy);
        }
        return resized;
    }

    private void prune(long now) {
        Iterator<long[]> values = windows.values().iterator();
        while (values.hasNext()) {
            long[] times = values.next();
            if (now - times[times.length - 1] >= WINDOW_MILLIS) {
                values.remove();
            }
        }
    }
}
