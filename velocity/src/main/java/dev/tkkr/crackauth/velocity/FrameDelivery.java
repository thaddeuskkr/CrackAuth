package dev.tkkr.crackauth.velocity;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.BiConsumer;
import java.util.function.Consumer;
import java.util.function.Predicate;

/** One outstanding frame per connection. Retries reuse the nonce and never extend the signed expiry. */
final class FrameDelivery<C> {
    private static final int ATTEMPTS = 3;
    private final Map<C, byte[]> pending = new ConcurrentHashMap<>();
    private final Consumer<Runnable> later;
    private final Predicate<C> current;
    private final BiConsumer<C, byte[]> send;
    private final Consumer<C> failed;

    FrameDelivery(Consumer<Runnable> later, Predicate<C> current, BiConsumer<C, byte[]> send, Consumer<C> failed) {
        this.later = later;
        this.current = current;
        this.send = send;
        this.failed = failed;
    }

    void acknowledge(C connection) {
        pending.remove(connection);
    }

    void start(C connection, byte[] frame) {
        if (pending.putIfAbsent(connection, frame) == null) {
            attempt(connection, frame, ATTEMPTS);
        }
    }

    private void attempt(C connection, byte[] frame, int remaining) {
        if (pending.get(connection) != frame) {
            return;
        }
        // The first HELLO may precede Velocity publishing the new current server.
        if (remaining < ATTEMPTS && !current.test(connection)) {
            pending.remove(connection, frame);
        } else if (remaining == 0) {
            if (pending.remove(connection, frame)) {
                failed.accept(connection);
            }
        } else {
            later.accept(() -> attempt(connection, frame, remaining - 1));
            send.accept(connection, frame);
        }
    }
}
