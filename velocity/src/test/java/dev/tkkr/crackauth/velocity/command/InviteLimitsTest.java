package dev.tkkr.crackauth.velocity.command;

import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

class InviteLimitsTest {
    private static final ZoneId ZONE = ZoneId.of("Asia/Singapore");
    private static final Instant NOW = LocalDateTime.of(2026, 12, 14, 12, 0).atZone(ZONE).toInstant();

    @Test
    void optionsPreserveDateAndTimeAndRejectAmbiguousRestrictions() {
        var spec = InviteLimits.parse("2027-01-01 19:00 --name Steve --network 2 --description Staff meeting");
        assertEquals("2027-01-01 19:00", spec.expiry());
        assertEquals("Steve", spec.options().username());
        assertEquals(2, spec.options().networkLimit());
        assertEquals("Staff meeting", spec.options().description());
        for (String invalid : java.util.List.of("--name Steve --name Alex", "--network unlimited", "--network 0",
                "--description", "--unknown foo", "--name too short")) {
            assertThrows(IllegalArgumentException.class, () -> InviteLimits.parse("7d " + invalid));
        }
    }

    private static Long expiry(String text) {
        return InviteLimits.expiry(text, NOW, ZONE);
    }

    @Test
    void parsesUses() {
        assertEquals(1, InviteLimits.uses("1"));
        assertEquals(25, InviteLimits.uses("25"));
        assertNull(InviteLimits.uses("Unlimited"));
        assertThrows(IllegalArgumentException.class, () -> InviteLimits.uses("0"));
        assertThrows(IllegalArgumentException.class, () -> InviteLimits.uses("lots"));
    }

    @Test
    void parsesDurations() {
        assertEquals(NOW.plus(Duration.ofMinutes(30)).toEpochMilli(), expiry("30m"));
        assertEquals(NOW.plus(Duration.ofDays(7)).toEpochMilli(), expiry("7d"));
        assertEquals(NOW.plus(Duration.ofDays(14)).toEpochMilli(), expiry("2w"));
        assertEquals(NOW.plus(Duration.ofHours(36)).toEpochMilli(), expiry("1d12h"));
        assertNull(expiry("never"));
    }

    @Test
    void aDateMeansTheEndOfThatDay() {
        assertEquals(LocalDateTime.of(2027, 1, 1, 0, 0).atZone(ZONE).toInstant().toEpochMilli(),
                expiry("2026-12-31"));
        assertEquals(LocalDateTime.of(2026, 12, 31, 18, 0).atZone(ZONE).toInstant().toEpochMilli(),
                expiry("2026-12-31 18:00"));
        assertEquals(LocalDateTime.of(2026, 12, 31, 18, 0).atZone(ZONE).toInstant().toEpochMilli(),
                expiry("2026-12-31T18:00"));
    }

    @Test
    void refusesThePastNonsenseAndTheFarFuture() {
        assertThrows(IllegalArgumentException.class, () -> expiry("2026-12-14 11:00"));
        assertThrows(IllegalArgumentException.class, () -> expiry("2026-12-13"));
        assertThrows(IllegalArgumentException.class, () -> expiry("0d"));
        assertThrows(IllegalArgumentException.class, () -> expiry("tomorrow"));
        assertThrows(IllegalArgumentException.class, () -> expiry("2027-02-29 13:00"));
        assertThrows(IllegalArgumentException.class, () -> expiry("2027-01-02 24:00"));
        assertThrows(IllegalArgumentException.class, () -> expiry("2040-01-01"));
        assertThrows(IllegalArgumentException.class, () -> expiry("99999999999d"));
    }
}
