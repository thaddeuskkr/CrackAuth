package dev.tkkr.crackauth.common;

import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;

/** Remembers accepted frame nonces for {@link AuthFrame#MAX_AGE} so a captured frame cannot be accepted twice. */
public final class NonceCache {
    private final Map<String, Long> seen = new LinkedHashMap<>();
    private final long lifetimeMillis;
    private final int capacity;

    public NonceCache() {
        this(AuthFrame.MAX_AGE.toMillis() * 2 + 1_000, 100_000);
    }

    NonceCache(long lifetimeMillis, int capacity) {
        this.lifetimeMillis = lifetimeMillis;
        this.capacity = capacity;
    }

    /** Records {@code nonce} and returns true, or returns false if it was already recorded and has not expired. */
    public synchronized boolean accept(String nonce, long now) {
        prune(now);
        if (seen.containsKey(nonce)) {
            return false;
        }
        if (seen.size() >= capacity) {
            // Refusing new frames is safer than forgetting nonces that are still valid.
            return false;
        }
        seen.put(nonce, now + lifetimeMillis);
        return true;
    }

    private void prune(long now) {
        Iterator<Map.Entry<String, Long>> entries = seen.entrySet().iterator();
        while (entries.hasNext()) {
            if (entries.next().getValue() > now) {
                return;
            }
            entries.remove();
        }
    }
}
