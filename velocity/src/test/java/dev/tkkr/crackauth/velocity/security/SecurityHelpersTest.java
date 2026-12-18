package dev.tkkr.crackauth.velocity.security;

import org.junit.jupiter.api.Test;
import dev.tkkr.crackauth.velocity.security.InviteTokens;

import java.net.InetAddress;
import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SecurityHelpersTest {
    private static byte[] ip(String text) throws Exception {
        return AddressPrefix.canonical(InetAddress.getByName(text));
    }

    @Test
    void addressPrefixesMatchWithinTheirNetwork() throws Exception {
        AddressPrefix exact = new AddressPrefix(32, 64);
        AddressPrefix wide = new AddressPrefix(24, 48);

        assertTrue(exact.matches(ip("203.0.113.7"), ip("203.0.113.7")));
        assertFalse(exact.matches(ip("203.0.113.7"), ip("203.0.113.8")));
        assertTrue(wide.matches(ip("203.0.113.7"), ip("203.0.113.200")));
        assertFalse(wide.matches(ip("203.0.113.7"), ip("203.0.114.7")));
        assertTrue(exact.matches(ip("2001:db8:1:2:aaaa::1"), ip("2001:db8:1:2:bbbb::9")));
        assertFalse(exact.matches(ip("2001:db8:1:2::1"), ip("2001:db8:1:3::1")));
        assertFalse(exact.matches(ip("203.0.113.7"), ip("2001:db8::1")));
        assertTrue(new AddressPrefix(20, 64).matches(ip("10.0.15.1"), ip("10.0.0.1")));
        assertFalse(new AddressPrefix(20, 64).matches(ip("10.0.16.1"), ip("10.0.0.1")));
    }

    @Test
    void mappedAddressesCountAsIpv4() throws Exception {
        assertEquals(4, ip("::ffff:203.0.113.7").length);
        assertTrue(new AddressPrefix(32, 64).matches(ip("::ffff:203.0.113.7"), ip("203.0.113.7")));
    }

    @Test
    void networkKeysGroupAddressesByPrefix() throws Exception {
        AddressPrefix prefix = new AddressPrefix(32, 64);

        assertEquals("203.0.113.7/32", prefix.key(ip("203.0.113.7")));
        assertEquals(prefix.key(ip("2001:db8:1:2::1")), prefix.key(ip("2001:db8:1:2:ffff::9")));
        assertNotEquals(prefix.key(ip("2001:db8:1:2::1")), prefix.key(ip("2001:db8:1:3::1")));
    }

    @Test
    void rateLimiterAllowsAFixedNumberPerMinute() {
        RateLimiter limiter = new RateLimiter(3);

        assertTrue(limiter.tryAcquire("a", 0));
        assertTrue(limiter.tryAcquire("a", 1));
        assertTrue(limiter.tryAcquire("a", 2));
        assertFalse(limiter.tryAcquire("a", 3));
        assertTrue(limiter.tryAcquire("b", 3));
        assertTrue(limiter.tryAcquire("a", 60_000));
        assertFalse(limiter.tryAcquire("a", 60_000));
        assertTrue(limiter.tryAcquire("a", 60_001));
    }

    @Test
    void reducingThenRestoringTheRateLimitKeepsRecentAttempts() {
        RateLimiter limiter = new RateLimiter(3);
        assertTrue(limiter.tryAcquire("a", 0));
        assertTrue(limiter.tryAcquire("a", 1));
        assertTrue(limiter.tryAcquire("a", 2));
        limiter.reconfigure(1);
        assertFalse(limiter.tryAcquire("a", 3));
        limiter.reconfigure(3);
        assertFalse(limiter.tryAcquire("a", 4));
        assertTrue(limiter.tryAcquire("a", 60_000));
        assertFalse(limiter.tryAcquire("a", 60_000));
    }

    @Test
    void lockoutsLockAPairAfterTooManyFailures() {
        Lockouts lockouts = new Lockouts(3, Duration.ofMinutes(15));

        assertFalse(lockouts.fail("steve", "n1", 0));
        assertFalse(lockouts.fail("steve", "n1", 1));
        assertTrue(lockouts.fail("steve", "n1", 2));
        assertEquals(15 * 60_000, lockouts.remaining("steve", "n1", 2));
        assertEquals(0, lockouts.remaining("steve", "n2", 2));
        assertEquals(0, lockouts.remaining("alex", "n1", 2));
        assertFalse(lockouts.fail("steve", "n1", 3));
        assertEquals(0, lockouts.remaining("steve", "n1", 15 * 60_000 + 2));
    }

    @Test
    void lockoutsForgetOldFailuresAndSuccesses() {
        Lockouts lockouts = new Lockouts(2, Duration.ofMinutes(1));

        lockouts.fail("steve", "n", 0);
        assertFalse(lockouts.fail("steve", "n", 60_000));
        lockouts.succeed("steve", "n");
        assertFalse(lockouts.fail("steve", "n", 60_001));
    }

    @Test
    void inviteTokensAreLongRandomAndHashed() {
        String token = InviteTokens.generate();
        assertEquals(43, token.length());
        assertTrue(InviteTokens.wellFormed(token));
        assertFalse(InviteTokens.wellFormed(token + "x"));
        assertFalse(InviteTokens.wellFormed("../" + token.substring(3)));
        assertNotEquals(token, InviteTokens.generate());
        assertEquals(64, InviteTokens.hash(token).length());
        assertEquals("https://example.net/invite#" + token, InviteTokens.link("https://example.net", token));
    }
}
