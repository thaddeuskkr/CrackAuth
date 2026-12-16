package dev.tkkr.crackauth.common;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

class AuthFrameTest {
    @Test
    void rotationIsExplicitAndRejectsShortKeys(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir)
            throws Exception {
        var file = dir.resolve("rotation.txt");
        org.junit.jupiter.api.Assertions.assertNull(Secrets.rotationKey(file));
        java.nio.file.Files.writeString(file, "short");
        assertThrows(IllegalStateException.class, () -> Secrets.rotationKey(file));
        byte[] key = "a".repeat(32).getBytes(java.nio.charset.StandardCharsets.UTF_8);
        java.nio.file.Files.write(file, key);
        byte[] frame = new AuthFrame(key).encode(AuthFrame.Type.AUTHENTICATED, PLAYER, NOW);
        assertNotNull(Secrets.rotationKey(file).verify(frame, PLAYER, NOW).frame());
    }

    private static final byte[] SECRET = "0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8);
    private static final UUID PLAYER = Usernames.offlineId("Steve");
    private static final long NOW = 1_800_000_000_000L;

    private final AuthFrame frames = new AuthFrame(SECRET);

    @Test
    void verifiesAFrameForTheSamePlayer() {
        var result = frames.verify(frames.encode(AuthFrame.Type.AUTHENTICATED, PLAYER, NOW), PLAYER, NOW + 500);

        assertNotNull(result.frame());
        assertEquals(AuthFrame.Type.AUTHENTICATED, result.frame().type());
        assertEquals(PLAYER, result.frame().player());
    }

    @Test
    void refusesAFrameForAnotherPlayer() {
        byte[] frame = frames.encode(AuthFrame.Type.AUTHENTICATED, PLAYER, NOW);

        assertEquals(AuthFrame.Refusal.WRONG_PLAYER, frames.verify(frame, Usernames.offlineId("Alex"), NOW).refusal());
    }

    @Test
    void refusesOldAndFutureFrames() {
        byte[] frame = frames.encode(AuthFrame.Type.AUTHENTICATED, PLAYER, NOW);
        long limit = AuthFrame.MAX_AGE.toMillis();

        assertEquals(AuthFrame.Refusal.EXPIRED, frames.verify(frame, PLAYER, NOW + limit + 1).refusal());
        assertEquals(AuthFrame.Refusal.EXPIRED, frames.verify(frame, PLAYER, NOW - limit - 1).refusal());
        assertNotNull(frames.verify(frame, PLAYER, NOW + limit).frame());
    }

    @Test
    void refusesEveryChangedByte() {
        byte[] frame = frames.encode(AuthFrame.Type.AUTHENTICATED, PLAYER, NOW);
        for (int i = 1; i < frame.length; i++) {
            byte[] changed = frame.clone();
            changed[i] ^= 1;
            assertEquals(AuthFrame.Refusal.BAD_MAC, frames.verify(changed, PLAYER, NOW).refusal(), "byte " + i);
        }
    }

    @Test
    void refusesAFrameMadeWithAnotherSecret() {
        var other = new AuthFrame("another-secret-that-is-long-enough-to-use".getBytes(StandardCharsets.UTF_8));
        byte[] frame = other.encode(AuthFrame.Type.AUTHENTICATED, PLAYER, NOW);

        assertEquals(AuthFrame.Refusal.BAD_MAC, frames.verify(frame, PLAYER, NOW).refusal());
    }

    @Test
    void refusesWrongLengthsAndVersions() {
        byte[] frame = frames.encode(AuthFrame.Type.AUTHENTICATED, PLAYER, NOW);
        byte[] versioned = frame.clone();
        versioned[0] = 2;

        assertEquals(AuthFrame.Refusal.MALFORMED, frames.verify(new byte[0], PLAYER, NOW).refusal());
        assertEquals(AuthFrame.Refusal.MALFORMED, frames.verify(null, PLAYER, NOW).refusal());
        assertEquals(AuthFrame.Refusal.MALFORMED,
                frames.verify(java.util.Arrays.copyOf(frame, frame.length + 1), PLAYER, NOW).refusal());
        assertEquals(AuthFrame.Refusal.MALFORMED, frames.verify(versioned, PLAYER, NOW).refusal());
    }

    @Test
    void encodesTheDocumentedLayout() {
        byte[] nonce = new byte[16];
        byte[] frame = frames.encode(AuthFrame.Type.AUTHENTICATED, PLAYER, NOW, nonce);

        assertEquals(74, frame.length);
        assertEquals(1, frame[0]);
        assertEquals(1, frame[1]);
        assertArrayEquals(nonce, java.util.Arrays.copyOfRange(frame, 26, 42));
    }

    @Test
    void refusesShortSecrets() {
        assertThrows(IllegalArgumentException.class, () -> new AuthFrame(new byte[31]));
    }
}
