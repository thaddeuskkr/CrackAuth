package dev.tkkr.crackauth.velocity.gate;

import dev.tkkr.crackauth.velocity.TestSupport;
import dev.tkkr.crackauth.velocity.config.Settings;
import dev.tkkr.crackauth.velocity.mojang.NameGuard;
import dev.tkkr.crackauth.velocity.mojang.PremiumNames;
import dev.tkkr.crackauth.velocity.security.AddressPrefix;
import dev.tkkr.crackauth.velocity.security.Lockouts;
import dev.tkkr.crackauth.velocity.security.RateLimiter;
import dev.tkkr.crackauth.velocity.storage.Account;
import dev.tkkr.crackauth.velocity.storage.SqlAccountStore;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.util.Map;
import java.util.function.Consumer;

import static dev.tkkr.crackauth.velocity.TestSupport.section;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

class JoinGateTest {
    private static final String HOST = "cracked.example.net";
    private static final InetAddress HOME = address("203.0.113.7");
    private static final InetAddress ELSEWHERE = address("198.51.100.9");

    private final SqlAccountStore store = TestSupport.store();
    private final TestSupport.FakePremium premium = new TestSupport.FakePremium();
    private final Lockouts lockouts = new Lockouts(5, java.time.Duration.ofMinutes(15));
    private Settings settings = TestSupport.settings(config -> { });
    private RateLimiter limiter = new RateLimiter(100);
    private final JoinGate gate = new JoinGate(() -> settings, store, new NameGuard(store, premium), limiter,
            lockouts);

    private static InetAddress address(String text) {
        try {
            return InetAddress.getByName(text);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private void configure(Consumer<Map<String, Object>> change) {
        settings = TestSupport.settings(change);
    }

    private long approved(String name) throws Exception {
        TestSupport.account(store, name, "hash", Account.Status.ACTIVE);
        return store.find(name.toLowerCase()).orElseThrow().id();
    }

    private void grant(long id, InetAddress from) throws Exception {
        store.createGrant(id, 0, AddressPrefix.canonical(from), System.currentTimeMillis() + 60_000, 0);
    }

    private JoinGate.Decision decide(String host, String name, InetAddress from) throws Exception {
        return gate.decide(host, name, from, System.currentTimeMillis());
    }

    private String denial(JoinGate.Decision decision) {
        return assertInstanceOf(JoinGate.Deny.class, decision).message();
    }

    @Test
    void ignoresEveryOtherHostname() throws Exception {
        approved("Steve");

        assertInstanceOf(JoinGate.Ignore.class, decide("play.example.net", "Steve", HOME));
        assertInstanceOf(JoinGate.Ignore.class, decide(null, "Steve", HOME));
    }

    @Test
    void matchesHostnamesWithoutRegardToCaseOrATrailingDot() throws Exception {
        grant(approved("Steve"), HOME);

        assertInstanceOf(JoinGate.Offline.class, decide("Cracked.Example.NET.", "Steve", HOME));
    }

    @Test
    void withTheBundledDefaultsAPlayerJoinsWithoutAGrantAndApprovesInGame() throws Exception {
        Map<String, Object> defaults = TestSupport.bundledConfig();
        settings = dev.tkkr.crackauth.velocity.config.SettingsLoader.parse(defaults, name -> null);
        approved("Steve");

        // No website step first: the connection gets in, frozen until the player approves it in a browser.
        assertInstanceOf(JoinGate.Offline.class, decide(HOST, "Steve", HOME));
        assertInstanceOf(JoinGate.Offline.class, decide(HOST, "Steve", ELSEWHERE));
        org.junit.jupiter.api.Assertions.assertTrue(settings.join().requireLogin());
        // Premium names still go to Mojang, and unregistered names are still refused.
        premium.answers.put("Notch", dev.tkkr.crackauth.velocity.mojang.PremiumNames.Answer.PREMIUM);
        assertInstanceOf(JoinGate.Authenticate.class, decide(HOST, "Notch", HOME));
        assertEquals("not-registered", denial(decide(HOST, "Nobody_here", HOME)));
    }

    @Test
    void letsAnApprovedAccountWithAGrantSkipAuthenticationOnce() throws Exception {
        long id = approved("Steve");
        grant(id, HOME);

        JoinGate.Offline offline = assertInstanceOf(JoinGate.Offline.class, decide(HOST, "Steve", HOME));
        assertEquals(id, offline.account().id());
        assertEquals("203.0.113.7/32", offline.network());
        assertEquals("no-grant", denial(decide(HOST, "Steve", HOME)));
    }

    @Test
    void refusesAGrantFromAnotherAddress() throws Exception {
        grant(approved("Steve"), HOME);

        assertEquals("no-grant", denial(decide(HOST, "Steve", ELSEWHERE)));
        assertInstanceOf(JoinGate.Offline.class, decide(HOST, "Steve", HOME));
    }

    @Test
    void refusesUnregisteredNamesOrHandsThemToMojang() throws Exception {
        assertEquals("not-registered", denial(decide(HOST, "Nobody", HOME)));

        configure(config -> config.put("unregistered-names", "authenticate"));
        assertInstanceOf(JoinGate.Authenticate.class, decide(HOST, "Nobody", HOME));
    }

    @Test
    void refusesInvalidNames() throws Exception {
        assertEquals("invalid-name", denial(decide(HOST, "no spaces", HOME)));
        assertEquals("invalid-name", denial(decide(HOST, "x", HOME)));
    }

    @Test
    void requiresTheRegisteredCapitals() throws Exception {
        grant(approved("Steve"), HOME);

        JoinGate.Deny deny = assertInstanceOf(JoinGate.Deny.class, decide(HOST, "steve", HOME));
        assertEquals("wrong-case", deny.message());
        assertEquals("Steve", deny.placeholders().get("name"));
    }

    @Test
    void refusesDisabledAccounts() throws Exception {
        TestSupport.account(store, "Gone", "hash", Account.Status.DISABLED);

        assertEquals("banned", denial(decide(HOST, "Gone", HOME)));
    }

    private void authenticated(JoinGate.Decision decision) {
        assertInstanceOf(JoinGate.Authenticate.class, decision);
    }

    @Test
    void aRegisteredNameThatIsPremiumGoesToMojangWithoutSpendingTheGrant() throws Exception {
        long id = approved("Notch");
        grant(id, HOME);
        premium.answers.put("Notch", PremiumNames.Answer.PREMIUM);

        // The premium player gets in through Mojang; a cracked client can't pass that.
        authenticated(decide(HOST, "Notch", HOME));
        // Any capitals: Mojang treats names without regard to case, and so does the check.
        authenticated(decide(HOST, "notch", HOME));
        premium.answers.put("Notch", PremiumNames.Answer.FREE);
        premium.answers.put("notch", PremiumNames.Answer.FREE);
        premium.calls = 0;
        // The PREMIUM answer is cached, so the name stays premium until the cache expires.
        authenticated(decide(HOST, "Notch", HOME));
        assertEquals(0, premium.calls);
        assertEquals(true, store.consumeGrant(id, AddressPrefix.canonical(HOME), java.util.Arrays::equals,
                System.currentTimeMillis()));
    }

    @Test
    void namesPremiumPlayersHaveUsedHereStayProtected() throws Exception {
        grant(approved("Dinnerbone"), HOME);
        new NameGuard(store, premium).premiumJoined("Dinnerbone", java.util.UUID.randomUUID(),
                System.currentTimeMillis());

        // Mojang says the name is free (the account was renamed), but a premium player used it here.
        authenticated(decide(HOST, "Dinnerbone", HOME));
        store.unprotectName("dinnerbone");
        assertInstanceOf(JoinGate.Offline.class, decide(HOST, "Dinnerbone", HOME));
    }

    @Test
    void protectingAWaitingNameCancelsLoginAndReleasingItRechecksOwnership() throws Exception {
        grant(approved("Steve"), HOME);
        var offline = assertInstanceOf(JoinGate.Offline.class, decide(HOST, "Steve", HOME));
        var sessions = new Sessions();
        sessions.expect(offline, 1234, 0);
        var session = sessions.start(TestSupport.player("Steve", offline.address()), settings.join(), 1)
                .orElseThrow();
        assertTrue(gate.current(session));
        var names = new NameGuard(store, premium);
        store.protectName("Steve", new java.util.UUID(0, 0), 2);
        assertFalse(gate.current(session));
        premium.answers.put("Steve", PremiumNames.Answer.PREMIUM);
        assertTrue(names.unprotect("sTEVE"));
        authenticated(decide(HOST, "Steve", HOME));
        names.premiumJoined("Steve", java.util.UUID.randomUUID(), 3);
        assertTrue(names.unprotect("Steve"));
        names.premiumJoined("Steve", java.util.UUID.randomUUID(), 4);
        assertTrue(store.nameProtected("steve"));
    }

    @Test
    void anUnreachableMojangAlwaysFailsClosed() throws Exception {
        grant(approved("Steve"), HOME);
        premium.fallback = PremiumNames.Answer.UNKNOWN;

        assertEquals("premium-check-failed", denial(decide(HOST, "Steve", HOME)));
        // An unregistered name goes to Mojang instead, so premium players aren't turned away.
        authenticated(decide(HOST, "Nobody", HOME));
    }

    @Test
    void premiumPlayersOnACrackedHostnameAreNeverTurnedAway() throws Exception {
        premium.answers.put("Jeb_", PremiumNames.Answer.PREMIUM);
        authenticated(decide(HOST, "Jeb_", HOME));

        // Even with a cracked account of a different case, or a disabled one.
        TestSupport.account(store, "jeb_", "hash", Account.Status.DISABLED);
        authenticated(decide(HOST, "Jeb_", HOME));
    }

    @Test
    void theRemovedPremiumSwitchesAreRefused() {
        org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class, () ->
                configure(config -> section(config, "join").put("refuse-premium-names", false)));
        org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class, () ->
                configure(config -> section(config, "join").put("premium-check-fail-closed", false)));
    }

    @Test
    void withoutRequiredGrantsAnApprovedNameIsEnough() throws Exception {
        approved("Steve");
        configure(config -> section(config, "join").put("require-web-grant", false));

        assertInstanceOf(JoinGate.Offline.class, decide(HOST, "Steve", HOME));
    }

    @Test
    void refusesLockedOutNetworks() throws Exception {
        grant(approved("Steve"), HOME);
        for (int i = 0; i < 5; i++) {
            lockouts.fail("steve", "203.0.113.7/32", System.currentTimeMillis());
        }

        assertEquals("locked-out", denial(decide(HOST, "Steve", HOME)));
    }

    @Test
    void rateLimitedNetworksAreSentToMojang() throws Exception {
        limiter.reconfigure(2);

        assertEquals("not-registered", denial(decide(HOST, "Nobody", HOME)));
        assertEquals("not-registered", denial(decide(HOST, "Nobody", HOME)));
        assertEquals("rate-limited",
                assertInstanceOf(JoinGate.Authenticate.class, decide(HOST, "Nobody", HOME)).reason());
        assertEquals("not-registered", denial(decide(HOST, "Nobody", ELSEWHERE)));
    }

    @Test
    void aRememberedLoginSkipsTheLoginInGameFromItsNetworkOnly() throws Exception {
        long id = approved("Steve");
        configure(config -> TestSupport.section(config, "join").put("remember-login", "7d"));
        grant(id, HOME);
        assertFalse(assertInstanceOf(JoinGate.Offline.class, decide(HOST, "Steve", HOME)).remembered());

        store.rememberLogin(id, 0, AddressPrefix.canonical(HOME), settings.join().prefix(), System.currentTimeMillis() + 60_000, 0);
        grant(id, HOME);
        assertTrue(assertInstanceOf(JoinGate.Offline.class, decide(HOST, "Steve", HOME)).remembered());
        // It never replaces the web grant: without one the join is still refused.
        assertEquals("no-grant", denial(decide(HOST, "Steve", HOME)));
        grant(id, ELSEWHERE);
        assertFalse(assertInstanceOf(JoinGate.Offline.class, decide(HOST, "Steve", ELSEWHERE)).remembered());

        // Turning the setting off stops it at once, even for logins already remembered.
        configure(config -> TestSupport.section(config, "join").put("remember-login", "off"));
        grant(id, HOME);
        assertFalse(assertInstanceOf(JoinGate.Offline.class, decide(HOST, "Steve", HOME)).remembered());
    }

    @Test
    void aReloadCannotCombineGrantFreeAndChallengeFreePolicies() throws Exception {
        configure(config -> section(config, "join").put("require-web-grant", false));
        long id = approved("Steve");
        var sessions = new Sessions();
        var first = assertInstanceOf(JoinGate.Offline.class, decide(HOST, "Steve", HOME));
        sessions.expect(first, 1234, 0);
        configure(config -> section(config, "join").put("login-methods", java.util.List.of()));
        var player = first.account().playerId();
        assertTrue(sessions.start(TestSupport.player("Steve", first.address()), settings.join(), 1).isEmpty());
        assertTrue(sessions.get(player).isEmpty());
        assertEquals("no-grant", denial(decide(HOST, "Steve", HOME)));
        grant(id, HOME);
        sessions.expect(assertInstanceOf(JoinGate.Offline.class, decide(HOST, "Steve", HOME)), 1234, 2);
        assertTrue(sessions.start(TestSupport.player("Steve", first.address()), settings.join(), 3).orElseThrow().authenticated());
    }
}
