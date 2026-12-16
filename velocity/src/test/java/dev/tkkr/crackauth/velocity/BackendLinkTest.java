package dev.tkkr.crackauth.velocity;

import dev.tkkr.crackauth.common.AuthFrame;
import dev.tkkr.crackauth.common.BackendHandshake;
import dev.tkkr.crackauth.common.BackendProtocol;
import dev.tkkr.crackauth.common.NonceCache;
import dev.tkkr.crackauth.common.Usernames;
import net.kyori.adventure.text.serializer.plain.PlainTextComponentSerializer;
import org.junit.jupiter.api.Test;

import java.util.ArrayDeque;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

class BackendLinkTest {
    private final UUID player = Usernames.offlineId("Steve");
    private final AuthFrame signer = new AuthFrame(new byte[32]);
    private final byte[] frame = signer.encode(AuthFrame.Type.AUTHENTICATED, player, 100);
    private final BackendLink link = new BackendLink();
    private final BackendProtocol.Hello hello = BackendProtocol.parse(BackendProtocol.hello(300, true));

    @Test
    void doctorDistinguishesTimeoutMismatchFromMissingOrLegacyHandshake() {
        Messages messages = new Messages(Map.of(), "https://example.net", "example.net");
        var plain = PlainTextComponentSerializer.plainText();
        var last = new BackendBridge.Observation(BackendLink.State.ACKNOWLEDGED, hello, System.currentTimeMillis());
        assertEquals(1, Diagnostics.describe(messages, "main", last, false, 300).size());
        var report = Diagnostics.describe(messages, "main", last, true, 300);
        assertTrue(plain.serialize(report.getFirst()).contains("confirmed a login"));
        assertTrue(plain.serialize(report.getLast()).contains("above 300"));
        var missing = new BackendBridge.Observation(BackendLink.State.MISSING, null, System.currentTimeMillis());
        assertTrue(plain.serialize(Diagnostics.describe(messages, "main", missing, true, 300).getFirst())
                .contains("missed HELLO"));
        var legacy = new BackendBridge.Observation(BackendLink.State.READY,
                BackendProtocol.parse(new byte[]{AuthFrame.HELLO}), System.currentTimeMillis());
        assertTrue(plain.serialize(Diagnostics.describe(messages, "main", legacy, true, 300).getLast())
                .contains("old handshake"));
    }

    @Test
    void lostFrameThenLostAckDoesNotRepeatTheUnlock() {
        assertTrue(link.hello(hello));
        assertFalse(link.begin(frame));
        link.connected();
        assertTrue(link.begin(frame));
        assertFalse(link.hello(hello));
        assertFalse(link.acknowledge(new byte[]{AuthFrame.ACK}));
        byte[] other = signer.encode(AuthFrame.Type.AUTHENTICATED, player, 100);
        assertFalse(link.acknowledge(BackendProtocol.acknowledgement(other)));

        BackendHandshake backend = new BackendHandshake();
        NonceCache nonces = new NonceCache();
        ArrayDeque<Runnable> later = new ArrayDeque<>();
        AtomicInteger attempts = new AtomicInteger();
        FrameDelivery<String> delivery = new FrameDelivery<>(later::add, ignored -> true, (server, data) -> {
            assertSame(frame, data);
            switch (attempts.incrementAndGet()) {
                case 1 -> { } // Frame lost.
                case 2 -> assertNull(backend.verify(player, data, 1100, signer, null, nonces)); // ACK lost.
                case 3 -> assertTrue(link.acknowledge(backend.retry(data, 2100)));
                default -> fail("Unexpected send");
            }
        }, ignored -> fail("Unexpected timeout"));
        delivery.start("main", frame);
        later.remove().run();
        later.remove().run();
        delivery.acknowledge("main");
        later.remove().run();
        assertTrue(later.isEmpty());
        assertEquals(BackendLink.State.ACKNOWLEDGED, link.state());
        assertFalse(link.timeout(BackendLink.State.SENT));
        assertFalse(link.begin(other));
        assertNull(backend.retry(other, 2200));
        assertEquals("REPLAY", new BackendHandshake().verify(player, frame, 2300, signer, null, nonces));
    }

    @Test
    void postConnectMayPrecedeHelloAndLegacyAckOnlyWorksForLegacyHello() {
        link.connected();
        assertFalse(link.begin(frame));
        assertTrue(link.hello(BackendProtocol.parse(new byte[]{AuthFrame.HELLO})));
        assertFalse(link.timeout(BackendLink.State.WAITING));
        assertTrue(link.begin(frame));
        assertTrue(link.acknowledge(new byte[]{AuthFrame.ACK}));
    }

    @Test
    void missingAndFailedConnectionsStayClosed() {
        link.connected();
        assertTrue(link.timeout(BackendLink.State.WAITING));
        assertFalse(link.hello(hello));
        assertFalse(link.begin(frame));
        BackendLink next = new BackendLink();
        next.connected();
        next.hello(hello);
        assertTrue(next.begin(frame));
        assertTrue(next.timeout(BackendLink.State.SENT));
        assertFalse(next.acknowledge(BackendProtocol.acknowledgement(frame)));
    }

    @Test
    void malformedUnknownAndUnconfiguredBackendsCannotStartDelivery() {
        assertNull(BackendProtocol.parse(new byte[0]));
        assertNull(BackendProtocol.parse(new byte[]{AuthFrame.HELLO, 1}));
        assertNull(BackendProtocol.parse(new byte[]{AuthFrame.ACK}));
        byte[] incompatible = BackendProtocol.hello(300, true);
        incompatible[1] = 99;
        link.connected();
        assertTrue(link.hello(BackendProtocol.parse(incompatible)));
        assertEquals(BackendLink.State.INCOMPATIBLE, link.state());
        assertFalse(link.hello(hello));
        assertFalse(link.begin(frame));
        BackendLink missingKey = new BackendLink();
        missingKey.connected();
        missingKey.hello(BackendProtocol.parse(BackendProtocol.hello(300, false)));
        assertEquals(BackendLink.State.UNCONFIGURED, missingKey.state());
        assertFalse(missingKey.begin(frame));
    }
}
