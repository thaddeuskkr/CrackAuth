package dev.tkkr.crackauth.minecraft;

import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Players who skipped Mojang authentication and haven't proven who they are yet. Read from network threads by the
 * packet mixins, so everything here is thread-safe.
 */
public final class Locks {
    /** Where a locked player is held, and what needs correcting on the next tick. */
    static final class Lock {
        final double x;
        final double y;
        final double z;
        final float yaw;
        final float pitch;
        final long lockedAt;
        int helloCount = 1;
        boolean disconnecting;

        boolean expired(long now, long timeoutMillis) {
            return disconnecting || now - lockedAt >= timeoutMillis;
        }
        volatile boolean moved;
        volatile boolean refused;
        /** The highest block-change sequence of a dropped packet, so the client can drop its predictions. */
        volatile int sequence = -1;

        Lock(double x, double y, double z, float yaw, float pitch, long lockedAt) {
            this.x = x;
            this.y = y;
            this.z = z;
            this.yaw = yaw;
            this.pitch = pitch;
            this.lockedAt = lockedAt;
        }
    }

    private static final Map<UUID, Lock> LOCKS = new ConcurrentHashMap<>();

    private Locks() {
    }

    public static boolean locked(UUID player) {
        return LOCKS.containsKey(player);
    }

    /** Records that a locked player tried to move, so the next tick puts them back. */
    public static void moved(UUID player) {
        Lock lock = LOCKS.get(player);
        if (lock != null) {
            lock.moved = true;
        }
    }

    /**
     * Records that the server dropped an action from a locked player, so the next tick puts their client back in step:
     * inventory, held slot and any blocks it predicted would change.
     */
    public static void refused(UUID player, int sequence) {
        Lock lock = LOCKS.get(player);
        if (lock != null) {
            if (sequence > lock.sequence) {
                lock.sequence = sequence;
            }
            lock.refused = true;
        }
    }

    static void lock(UUID player, Lock lock) {
        LOCKS.put(player, lock);
    }

    static Lock get(UUID player) {
        return LOCKS.get(player);
    }

    static boolean unlock(UUID player) {
        return LOCKS.remove(player) != null;
    }

    static Map<UUID, Lock> all() {
        return LOCKS;
    }
}
