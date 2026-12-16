package dev.tkkr.crackauth.minecraft;

import dev.tkkr.crackauth.common.AuthFrame;
import dev.tkkr.crackauth.common.BackendHandshake;
import dev.tkkr.crackauth.common.BackendProtocol;
import dev.tkkr.crackauth.common.NonceCache;
import dev.tkkr.crackauth.common.Usernames;
import org.junit.jupiter.api.Test;

import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

class BackendHandshakeTest {
    @Test
    void signedFramesAndRotationShareOneReplayCache() {
        UUID player = Usernames.offlineId("Steve");
        AuthFrame old = new AuthFrame(new byte[32]);
        byte[] secret = new byte[32];
        secret[0] = 1;
        AuthFrame next = new AuthFrame(secret);
        NonceCache nonces = new NonceCache();
        BackendHandshake backend = new BackendHandshake();
        byte[] frame = next.encode(AuthFrame.Type.AUTHENTICATED, player, 10);
        assertEquals("BAD_MAC", backend.verify(player, frame, 20, old, null, nonces));
        assertEquals("WRONG_PLAYER", backend.verify(UUID.randomUUID(), frame, 20, old, next, nonces));
        assertNull(backend.retry(frame, 20));
        assertNull(backend.verify(player, frame, 20, old, next, nonces));
        assertTrue(BackendProtocol.parse(BackendProtocol.hello(300, true)).accepts(backend.retry(frame, 30), frame));
        assertNull(backend.retry(frame, 40_000));
        assertEquals("REPLAY", new BackendHandshake().verify(player, frame, 30, next, null, nonces));
    }
}
