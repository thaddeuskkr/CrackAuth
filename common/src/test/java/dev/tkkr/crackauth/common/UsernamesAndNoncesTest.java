package dev.tkkr.crackauth.common;

import org.junit.jupiter.api.Test;

import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class UsernamesAndNoncesTest {
    @Test
    void acceptsOnlyMinecraftNames() {
        assertTrue(Usernames.valid("Steve"));
        assertTrue(Usernames.valid("a_b"));
        assertTrue(Usernames.valid("ABCDEFGHIJKLMNOP"));
        assertFalse(Usernames.valid("ab"));
        assertFalse(Usernames.valid("ABCDEFGHIJKLMNOPQ"));
        assertFalse(Usernames.valid("Ste ve"));
        assertFalse(Usernames.valid("Stéve"));
        assertFalse(Usernames.valid("Steve\n"));
        assertFalse(Usernames.valid(null));
    }

    @Test
    void offlineIdsMatchVelocityAndDependOnCase() {
        // Velocity and vanilla derive the same UUID; this is the well-known offline UUID of "Notch".
        assertEquals(UUID.fromString("b50ad385-829d-3141-a216-7e7d7539ba7f"), Usernames.offlineId("Notch"));
        assertNotEquals(Usernames.offlineId("notch"), Usernames.offlineId("Notch"));
        assertTrue(Usernames.isOfflineId(Usernames.offlineId("Notch")));
        assertFalse(Usernames.isOfflineId(UUID.fromString("069a79f4-44e9-4726-a5be-fca90e38aaf5")));
    }

    @Test
    void nonceCacheRefusesRepeatsUntilTheyExpire() {
        var cache = new NonceCache(1_000, 10);

        assertTrue(cache.accept("a", 0));
        assertFalse(cache.accept("a", 999));
        assertTrue(cache.accept("a", 1_000));
    }

    @Test
    void nonceCacheRefusesWhenFull() {
        var cache = new NonceCache(1_000, 2);

        assertTrue(cache.accept("a", 0));
        assertTrue(cache.accept("b", 0));
        assertFalse(cache.accept("c", 0));
        assertTrue(cache.accept("c", 1_000));
    }
}
