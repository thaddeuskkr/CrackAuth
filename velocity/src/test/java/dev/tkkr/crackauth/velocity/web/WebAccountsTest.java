package dev.tkkr.crackauth.velocity.web;

import dev.tkkr.crackauth.velocity.TestSupport;
import dev.tkkr.crackauth.velocity.config.Settings;
import dev.tkkr.crackauth.velocity.mojang.NameGuard;
import dev.tkkr.crackauth.velocity.mojang.PremiumNames;
import dev.tkkr.crackauth.velocity.security.AddressPrefix;
import dev.tkkr.crackauth.velocity.security.InviteTokens;
import dev.tkkr.crackauth.velocity.security.Lockouts;
import dev.tkkr.crackauth.velocity.security.PasswordHasher;
import dev.tkkr.crackauth.velocity.storage.Account;
import dev.tkkr.crackauth.velocity.storage.SqlAccountStore;
import dev.tkkr.crackauth.velocity.storage.WebSession;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Consumer;

import static dev.tkkr.crackauth.velocity.TestSupport.section;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class WebAccountsTest {
    private static final String PASSWORD = "correct horse battery";
    private static final InetAddress HOME = address("203.0.113.7");
    private static final InetAddress ELSEWHERE = address("198.51.100.9");

    /** Connections waiting in game, as the proxy would report them. */
    private static final class FakeConnections implements Connections {
        final Map<Long, Game> games = new HashMap<>();

        @Override
        public Optional<Game> game(java.util.UUID playerId, long accountId) {
            return Optional.ofNullable(games.get(accountId));
        }

        @Override
        public boolean disconnect(java.util.UUID playerId, long accountId, String connectionId) {
            return game(playerId, accountId).filter(game -> game.id().equals(connectionId))
                    .map(game -> games.remove(accountId, game)).orElse(false);
        }

        final Map<String, Waiting> waiting = new HashMap<>();
        final List<String> approved = new java.util.ArrayList<>();
        final List<String> denied = new java.util.ArrayList<>();
        final List<java.util.UUID> revoked = new java.util.ArrayList<>();

        @Override
        public void revoked(java.util.UUID playerId) {
            revoked.add(playerId);
        }

        final List<String> renamed = new java.util.ArrayList<>();

        @Override
        public void renamed(java.util.UUID playerId, String username) {
            renamed.add(playerId + " " + username);
        }

        @Override
        public Optional<Waiting> waiting(String code) {
            return Optional.ofNullable(waiting.get(code));
        }

        @Override
        public boolean approve(String code, long accountId) {
            Waiting found = waiting.get(code);
            if (found == null || found.accountId() != accountId) {
                return false;
            }
            waiting.remove(code);
            approved.add(code);
            return true;
        }

        @Override
        public boolean deny(String code, long accountId) {
            Waiting found = waiting.get(code);
            if (found == null || found.accountId() != accountId) {
                return false;
            }
            waiting.remove(code);
            denied.add(code);
            return true;
        }
    }

    private final SqlAccountStore store = TestSupport.store();
    private final PasswordHasher hasher = new PasswordHasher(8192, 1, 1);
    private final TestSupport.FakePremium premium = new TestSupport.FakePremium();
    private final Lockouts lockouts = new Lockouts(3, Duration.ofMinutes(15));
    private final FakeConnections connections = new FakeConnections();
    private Settings settings = TestSupport.settings(config -> { });
    private final WebAccounts web = new WebAccounts(() -> settings, store, hasher, new NameGuard(store, premium),
            lockouts, connections);

    private static InetAddress address(String text) {
        try {
            return InetAddress.getByName(text);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    @Test
    void successfulRecoveryClearsOnlyTheRecoveringNetworksLockout() throws Exception {
        account("Steve");
        String token = InviteTokens.generate();
        store.issueReset("steve", InviteTokens.hash(token), Long.MAX_VALUE);
        long now = System.currentTimeMillis();
        for (var address : List.of(HOME, ELSEWHERE)) {
            for (int i = 0; i < 3; i++) {
                web.signIn("Steve", "wrong", false, address, "test", now);
            }
            assertEquals(429, web.signIn("Steve", PASSWORD, false, address, "test", now).status());
        }
        String next = "replacement password";
        assertTrue(web.resetPassword(null, token, next, HOME, now).ok());
        assertEquals(200, web.signIn("Steve", next, false, HOME, "test", now).status());
        assertEquals(429, web.signIn("Steve", next, false, ELSEWHERE, "test", now).status());
    }

    @Test
    void resetDisconnectsOnlyTheLinkOwnerEvenWithAnotherBrowserSignedIn() throws Exception {
        long id = account("Steve");
        long alex = account("Alex");
        WebSession other = signIn("Alex");
        String token = InviteTokens.generate();
        Account target = store.issueReset("steve", InviteTokens.hash(token), Long.MAX_VALUE).orElseThrow();
        long now = System.currentTimeMillis();
        var result = web.resetPassword(other, token, "replacement password", HOME, now);
        assertTrue(result.ok());
        assertFalse(result.signOut());
        assertEquals(List.of(target.playerId()), connections.revoked);
        assertEquals(1, store.countWebSessions(alex, now));
        assertEquals("password-reset", store.audit(id, 0, Long.MAX_VALUE, 10).getFirst().action());
        String replacement = InviteTokens.generate();
        store.issueReset("alex", InviteTokens.hash(replacement), Long.MAX_VALUE);
        assertTrue(web.resetPassword(other, replacement, "another password", HOME, now).signOut());
        assertEquals(0, store.countWebSessions(alex, now));
    }

    private void configure(Consumer<Map<String, Object>> change) {
        settings = TestSupport.settings(change);
    }

    @Test
    void passkeyChallengesRequireSecureOriginsAndTheOriginalBrowser() throws Exception {
        long now = System.currentTimeMillis();
        account("Steve");
        var browser = signIn("Steve");
        var keys = web.passkeys;
        assertEquals("https://example.com", Passkeys.browserOrigin("https://EXAMPLE.com:443"));
        assertEquals("http://localhost:3456", Passkeys.browserOrigin("http://localhost:3456"));
        assertFalse(keys.begin("http://example.com", now).ok());
        assertFalse(keys.begin("https://example.com/page", now).ok());
        assertFalse(keys.begin("https://127.0.0.1", now).ok());
        String origin = "https://example.com";
        var start = keys.enroll(browser, "Laptop", origin, now);
        assertTrue(start.ok(), start.message());
        String id = (String) start.data().get("request");
        assertEquals(409, keys.register(signIn("Steve"), id, "{}", origin, now).status());
        assertEquals(409, keys.register(browser, id, "{}", origin, now).status());
        id = (String) keys.enroll(browser, "Phone", origin, now).data().get("request");
        assertEquals(409, keys.register(browser, id, "{}", origin, now + 120_000).status());
        id = (String) keys.enroll(browser, "Phone", origin, now).data().get("request");
        assertEquals(409, keys.register(browser, id, "{}", "https://other.example.com", now).status());
        id = (String) keys.enroll(browser, "Phone", origin, now).data().get("request");
        assertEquals(400, keys.register(browser, id, "{}", origin, now).status());
        assertEquals(409, keys.register(browser, id, "{}", origin, now).status());
        assertTrue(store.credentials().keys(browser.account().id()).isEmpty());
    }

    @Test
    void credentialChangesRequireTheCurrentPasswordAndAnActiveSession() throws Exception {
        long now = System.currentTimeMillis();
        long id = account("Steve");
        var browser = signIn("Steve");
        var generate = WebAccounts.Edit.GENERATE;
        assertEquals(401, web.edit(null, generate, PASSWORD, null, HOME, now).status());
        assertFalse(web.edit(browser, generate, "incorrect", null, HOME, now).ok());
        assertEquals(0, store.credentials().remaining(id));
        assertTrue(web.edit(browser, generate, PASSWORD, null, HOME, now).ok());
        assertEquals(10, store.credentials().remaining(id));
        assertTrue(web.edit(browser, WebAccounts.Edit.DISABLE, PASSWORD, null, HOME, now).ok());
        assertEquals(0, store.credentials().remaining(id));
        store.endWebSession(browser.id());
        assertFalse(web.edit(browser, generate, PASSWORD, null, HOME, now).ok());
        assertEquals(0, store.credentials().remaining(id));
    }

    private String invite(Integer uses) {
        return TestSupport.invite(store, uses, null);
    }

    private WebAccounts.Outcome signup(String name, String token) throws Exception {
        return web.signup(token, name, PASSWORD, true, HOME, "test", System.currentTimeMillis());
    }

    private long account(String name) {
        return TestSupport.account(store, name, hasher.hash(PASSWORD), Account.Status.ACTIVE);
    }

    /** Signs in and returns the browser's session, as the cookie would find it. */
    private WebSession signIn(String name) throws Exception {
        WebAccounts.Outcome outcome = web.signIn(name, PASSWORD, false, HOME, "test", System.currentTimeMillis());
        assertTrue(outcome.ok(), outcome.message());
        return web.resolve(outcome.session().token(), System.currentTimeMillis()).orElseThrow();
    }

    @Test
    void passwordLimitsCountUnicodeCodePointsForSignupAndSignIn() throws Exception {
        settings = TestSupport.settings(config -> section(config, "password-policy").put("max-length", 200));
        String password = "𝄞".repeat(200);
        assertTrue(web.signup(invite(1), "Steve", password, false, HOME, "test", 0).ok());
        assertTrue(web.signIn("Steve", password, false, HOME, "test", 1).ok());
        assertFalse(web.signup(invite(1), "Alex", password + "x", false, HOME, "test", 2).ok());
    }

    @Test
    void signInPreservesStrongerImportedHashes() throws Exception {
        String hash = new PasswordHasher(16384, 2, 1).hash(PASSWORD);
        long id = TestSupport.account(store, "Steve", hash, Account.Status.ACTIVE);
        signIn("Steve");
        assertEquals(hash, store.findById(id).orElseThrow().passwordHash());
    }

    @Test
    void anInviteLinkCreatesAnActiveAccountAndSignsTheBrowserIn() throws Exception {
        assertEquals(404, signup("Steve", null).status());
        assertEquals(404, signup("Steve", "not-a-token").status());
        assertEquals(404, signup("Steve", "A".repeat(43)).status());

        WebAccounts.Outcome created = signup("Steve", invite(1));
        assertTrue(created.ok(), created.message());
        Account account = store.find("steve").orElseThrow();
        assertEquals(Account.Status.ACTIVE, account.status());
        assertEquals("203.0.113.7", account.createdAddress());
        assertTrue(hasher.verify(PASSWORD, account.passwordHash()));

        assertNotNull(created.session());
        assertTrue(created.session().persistent());
        WebSession session = web.resolve(created.session().token(), System.currentTimeMillis()).orElseThrow();
        assertEquals("Steve", session.account().username());
        assertTrue(web.authorize(session, HOME, System.currentTimeMillis()).ok());
    }

    @Test
    void checkingAnInviteReportsWhatIsLeft() throws Exception {
        long now = System.currentTimeMillis();
        String limited = TestSupport.invite(store, 3, now + 60_000);
        WebAccounts.Outcome outcome = web.invite(limited, now);
        assertTrue(outcome.ok());
        assertEquals(3, outcome.data().get("usesLeft"));
        assertEquals(now + 60_000, outcome.data().get("expiresAt"));

        WebAccounts.Outcome unlimited = web.invite(invite(null), now);
        assertTrue(unlimited.ok());
        assertNull(unlimited.data().get("usesLeft"));
        assertNull(unlimited.data().get("expiresAt"));

        assertEquals(404, web.invite(TestSupport.invite(store, 1, now - 1), now).status());
        assertEquals(404, web.invite("../../etc/passwd", now).status());
    }

    @Test
    void anInviteIsSpentOnlyAsOftenAsItAllows() throws Exception {
        String token = invite(2);

        assertTrue(signup("Steve", token).ok());
        assertTrue(signup("Alex", token).ok());
        assertEquals(404, signup("Herobrine", token).status());
        assertTrue(store.find("herobrine").isEmpty());
    }

    @Test
    void signupFollowsThePasswordPolicy() throws Exception {
        String token = invite(null);

        assertFalse(web.signup(token, "Steve", "short", false, HOME, null, 0).ok());
        assertFalse(web.signup(token, "Steve1234", "my steve1234 pass", false, HOME, null, 0).ok());
        assertFalse(web.signup(token, "Steve", "x".repeat(257), false, HOME, null, 0).ok());
        assertTrue(store.find("steve").isEmpty());

        configure(config -> {
            section(config, "password-policy").put("require-digit", true);
            section(config, "password-policy").put("require-symbol", true);
            section(config, "password-policy").put("min-length", 12);
        });
        WebAccounts.Outcome weak = web.signup(token, "Steve", "long enough password", false, HOME, null, 0);
        assertFalse(weak.ok());
        assertTrue(weak.message().contains("a digit"), weak.message());
        assertTrue(web.signup(token, "Steve", "long enough p4ssword!", false, HOME, null, 0).ok());
    }

    @Test
    void signupRefusesBadNamesTakenNamesAndEveryPremiumName() throws Exception {
        String token = invite(null);
        assertFalse(signup("no", token).ok());
        assertTrue(signup("Steve", token).ok());

        assertEquals("That name is taken.", signup("STEVE", token).message());
        premium.answers.put("Notch", PremiumNames.Answer.PREMIUM);
        premium.forget("Notch");
        assertFalse(signup("Notch", token).ok());
        premium.answers.put("Jeb_", PremiumNames.Answer.UNKNOWN);
        premium.forget("Jeb_");
        assertEquals(503, signup("Jeb_", token).status());
        // Mojang says it's free, but a premium player has joined the proxy with it.
        store.protectName("Grumm", java.util.UUID.randomUUID(), 0);
        assertFalse(signup("grumm", token).ok());
        assertTrue(store.find("notch").isEmpty());
        assertTrue(store.find("jeb_").isEmpty());
        assertTrue(store.find("grumm").isEmpty());
    }

    @Test
    void signingInStartsASessionThatOnlyTheCookieTokenOpens() throws Exception {
        account("Steve");
        long now = System.currentTimeMillis();

        WebAccounts.Outcome remembered = web.signIn("steve", PASSWORD, true, HOME, "test", now);
        assertTrue(remembered.ok(), remembered.message());
        assertTrue(remembered.session().persistent());
        assertEquals(now + Duration.ofDays(30).toMillis(), remembered.session().expiresAt());
        WebAccounts.Outcome brief = web.signIn("Steve", PASSWORD, false, HOME, "test", now);
        assertEquals(now + Duration.ofHours(12).toMillis(), brief.session().expiresAt());

        assertTrue(web.resolve(remembered.session().token(), now).isPresent());
        assertTrue(web.resolve(InviteTokensForTest.other(remembered.session().token()), now).isEmpty());
        assertTrue(web.resolve("garbage", now).isEmpty());
        assertTrue(web.resolve(null, now).isEmpty());
        assertTrue(web.resolve(brief.session().token(), brief.session().expiresAt()).isEmpty());
        assertEquals(2, store.countWebSessions(store.find("steve").orElseThrow().id(), now));
    }

    @Test
    void signingInGivesTheSameAnswerForUnknownNamesAndWrongPasswords() throws Exception {
        account("Steve");

        WebAccounts.Outcome wrong = web.signIn("Steve", "nope", true, HOME, null, 0);
        WebAccounts.Outcome unknown = web.signIn("Nobody", "nope", true, HOME, null, 0);
        assertEquals(401, wrong.status());
        assertEquals(wrong.message(), unknown.message());
        assertNull(wrong.session());
    }

    @Test
    void wrongPasswordsLockOutTheNetwork() throws Exception {
        account("Steve");
        long now = System.currentTimeMillis();
        for (int i = 0; i < 3; i++) {
            assertFalse(web.signIn("Steve", "nope", false, HOME, null, now).ok());
        }

        WebAccounts.Outcome locked = web.signIn("Steve", PASSWORD, false, HOME, null, now);
        assertEquals(429, locked.status());
        assertTrue(locked.message().startsWith("Too many wrong passwords"), locked.message());
        assertTrue(web.signIn("Steve", PASSWORD, false, ELSEWHERE, null, now).ok());
    }

    @Test
    void disablingAnAccountEndsItsSessions() throws Exception {
        account("Steve");
        WebAccounts.Outcome signedIn = web.signIn("Steve", PASSWORD, true, HOME, null, System.currentTimeMillis());
        store.changeStatus("steve", Account.Status.DISABLED);

        assertTrue(web.resolve(signedIn.session().token(), System.currentTimeMillis()).isEmpty());
        assertEquals(403, web.signIn("Steve", PASSWORD, true, HOME, null, 0).status());
        store.changeStatus("steve", Account.Status.ACTIVE);
        assertTrue(web.resolve(signedIn.session().token(), System.currentTimeMillis()).isEmpty());
    }

    @Test
    void gameDisconnectTargetsTheListedConnectionOnly() throws Exception {
        long id = account("Steve");
        account("Alex");
        WebSession steve = signIn("Steve");
        WebSession alex = signIn("Alex");
        var current = new Connections.Game("current", "203.0.113.7", 0, true);
        connections.games.put(id, current);
        assertEquals(current, web.sessions(steve, 1).data().get("game"));
        assertEquals(404, web.revoke(alex, "game", "current", 1).status());
        assertEquals(404, web.revoke(steve, "game", "stale", 1).status());
        assertTrue(web.revoke(steve, "game", "current", 1).ok());
        assertTrue(connections.games.isEmpty());
    }

    @Test
    void signingOutEndsOneOrEverySession() throws Exception {
        account("Steve");
        WebSession first = signIn("Steve");
        WebSession second = signIn("Steve");

        assertTrue(web.signOut(first).signOut());
        assertEquals(1, store.countWebSessions(first.account().id(), System.currentTimeMillis()));
        WebSession third = signIn("Steve");
        WebAccounts.Outcome everywhere = web.signOutEverywhere(third);
        assertTrue(everywhere.signOut());
        assertEquals(List.of(third.account().playerId()), connections.revoked);
        assertEquals("Signed out of 2 browsers.", everywhere.message());
        assertEquals(0, store.countWebSessions(second.account().id(), System.currentTimeMillis()));

        // Signing out everywhere also makes the next join ask for approval again.
        long id = second.account().id();
        store.rememberLogin(id, store.findById(id).orElseThrow().authVersion(), new byte[] {(byte) 203, 0, 113, 7}, new AddressPrefix(32, 64), System.currentTimeMillis() + 60_000, 0);
        assertEquals("Signed out of 1 browser. Your next join will need approval again.",
                web.signOutEverywhere(signIn("Steve")).message());
        assertFalse(store.loginRemembered(id, new byte[] {(byte) 203, 0, 113, 7}, java.util.Arrays::equals,
                System.currentTimeMillis()));
    }

    @Test
    void authorizingAJoinNeedsASessionAndGrantsTheVisitorsAddress() throws Exception {
        long id = account("Steve");
        assertEquals(401, web.authorize(null, HOME, 0).status());

        WebAccounts.Outcome outcome = web.authorize(signIn("Steve"), HOME, System.currentTimeMillis());
        assertTrue(outcome.ok(), outcome.message());
        assertEquals("203.0.113.7", outcome.data().get("address"));
        assertEquals("Steve", outcome.data().get("username"));
        assertEquals(List.of("password", "browser"), outcome.data().get("loginMethods"));
        assertTrue(store.consumeGrant(id, AddressPrefix.canonical(HOME), java.util.Arrays::equals,
                System.currentTimeMillis()));
    }

    @Test
    void anAccountWhoseNameBecamePremiumCannotAuthorize() throws Exception {
        account("Steve");
        WebSession session = signIn("Steve");
        premium.answers.put("Steve", PremiumNames.Answer.PREMIUM);
        premium.forget("Steve");

        assertEquals(409, web.authorize(session, HOME, System.currentTimeMillis()).status());
    }

    @Test
    void aPlayerWhoseNameWasTakenChoosesANewOneAndKeepsTheirId() throws Exception {
        account("Steve");
        java.util.UUID id = store.find("steve").orElseThrow().playerId();
        WebSession session = signIn("Steve");
        long now = System.currentTimeMillis();
        Map<String, Object> before = web.current(session, now).data();
        assertEquals(false, before.get("nameTaken"));
        assertEquals(false, before.get("canRename"));
        assertEquals(403, web.rename(session, "Alex", PASSWORD, HOME, now).status());

        premium.answers.put("Steve", PremiumNames.Answer.PREMIUM);
        premium.forget("Steve");
        premium.answers.put("Notch", PremiumNames.Answer.PREMIUM);
        premium.forget("Notch");
        account("Herobrine");
        Map<String, Object> taken = web.current(session, now).data();
        assertEquals(true, taken.get("nameTaken"));
        assertEquals(true, taken.get("canRename"));
        assertEquals(401, web.rename(session, "Alex", "wrong password", HOME, now).status());
        assertEquals(409, web.rename(session, "Notch", PASSWORD, HOME, now).status());
        assertEquals(409, web.rename(session, "herobrine", PASSWORD, HOME, now).status());
        assertEquals(400, web.rename(session, "no spaces", PASSWORD, HOME, now).status());
        premium.answers.put("Alex", PremiumNames.Answer.UNKNOWN);
        premium.forget("Alex");
        assertEquals(503, web.rename(session, "Alex", PASSWORD, HOME, now).status());
        premium.answers.remove("Alex");
        premium.forget("Alex");
        assertTrue(connections.renamed.isEmpty());

        WebAccounts.Outcome renamed = web.rename(session, "Alex", PASSWORD, HOME, now);
        assertTrue(renamed.ok(), renamed.message());
        assertEquals("Alex", renamed.data().get("username"));
        assertEquals(false, renamed.data().get("nameTaken"));
        Account account = store.find("alex").orElseThrow();
        assertEquals(id, account.playerId());
        assertTrue(store.find("steve").isEmpty());
        assertEquals(List.of(id + " Alex"), connections.renamed);

        // The account signs in and authorizes joins under the new name.
        WebSession refreshed = signIn("Alex");
        assertEquals(id, refreshed.account().playerId());
        assertTrue(web.authorize(refreshed, HOME, now).ok());
    }

    @Test
    void whoMayRenameFollowsTheSetting() throws Exception {
        account("Steve");
        WebSession session = signIn("Steve");
        long now = System.currentTimeMillis();

        configure(config -> config.put("renames", "always"));
        assertEquals(true, web.current(session, now).data().get("canRename"));
        assertTrue(web.rename(session, "Steve_", PASSWORD, HOME, now).ok());

        WebSession renamed = signIn("Steve_");
        premium.answers.put("Steve_", PremiumNames.Answer.PREMIUM);
        premium.forget("Steve_");
        configure(config -> config.put("renames", "never"));
        assertEquals(false, web.current(renamed, now).data().get("canRename"));
        assertEquals(403, web.rename(renamed, "Alex", PASSWORD, HOME, now).status());
    }

    @Test
    void grantsAreRefusedWhenTheServerDoesNotUseThem() throws Exception {
        account("Steve");
        WebSession session = signIn("Steve");
        configure(config -> section(config, "join").put("require-web-grant", false));

        assertEquals(409, web.authorize(session, HOME, 0).status());
    }

    @Test
    void aBrowserApprovesOnlyItsOwnAccountsConnections() throws Exception {
        long steve = account("Steve");
        long alex = account("Alex");
        long now = System.currentTimeMillis();
        connections.waiting.put("BCDFGHJK", new Connections.Waiting(steve, "Steve",
                AddressPrefix.canonical(HOME), now, now + 120_000));
        WebSession alexSession = signIn("Alex");
        WebSession steveSession = signIn("Steve");

        assertEquals(401, web.approval(null, "BCDFGHJK", HOME).status());
        // Another account sees the same answer as for a code that doesn't exist.
        assertEquals(404, web.approval(alexSession, "BCDFGHJK", HOME).status());
        assertEquals(web.approval(alexSession, "BCDFGHJK", HOME).message(),
                web.approval(alexSession, "ZZZZZZZZ", HOME).message());
        assertEquals(404, web.decide(alexSession, "BCDFGHJK", true, HOME).status());
        assertTrue(connections.approved.isEmpty());

        WebAccounts.Outcome details = web.approval(steveSession, "BCDFGHJK", HOME);
        assertTrue(details.ok());
        assertEquals("Steve", details.data().get("username"));
        assertEquals("203.0.113.7", details.data().get("address"));
        assertEquals(true, details.data().get("sameNetwork"));

        assertTrue(web.decide(steveSession, "BCDFGHJK", true, ELSEWHERE).ok());
        assertEquals(List.of("BCDFGHJK"), connections.approved);
        assertEquals(404, web.decide(steveSession, "BCDFGHJK", true, HOME).status());
        assertTrue(alex > 0);
    }

    @Test
    void aBrowserCanDenyAConnection() throws Exception {
        long steve = account("Steve");
        connections.waiting.put("BCDFGHJK", new Connections.Waiting(steve, "Steve",
                AddressPrefix.canonical(ELSEWHERE), 0, Long.MAX_VALUE));

        assertTrue(web.decide(signIn("Steve"), "BCDFGHJK", false, HOME).ok());
        assertEquals(List.of("BCDFGHJK"), connections.denied);
    }

    @Test
    void approvalsCanBeLimitedToTheGamesNetwork() throws Exception {
        long steve = account("Steve");
        connections.waiting.put("BCDFGHJK", new Connections.Waiting(steve, "Steve",
                AddressPrefix.canonical(HOME), 0, Long.MAX_VALUE));
        configure(config -> section(config, "join").put("approval-same-network", true));
        WebSession session = signIn("Steve");

        assertEquals(false, web.approval(session, "BCDFGHJK", ELSEWHERE).data().get("sameNetwork"));
        assertEquals(403, web.decide(session, "BCDFGHJK", true, ELSEWHERE).status());
        assertTrue(web.decide(session, "BCDFGHJK", true, HOME).ok());
    }

    @Test
    void approvalsAreOffWithoutTheBrowserMethod() throws Exception {
        long steve = account("Steve");
        connections.waiting.put("BCDFGHJK", new Connections.Waiting(steve, "Steve",
                AddressPrefix.canonical(HOME), 0, Long.MAX_VALUE));
        configure(config -> section(config, "join").put("login-methods", List.of("password")));

        assertEquals(404, web.approval(signIn("Steve"), "BCDFGHJK", HOME).status());
    }

    @Test
    void changingThePasswordNeedsTheCurrentOneAndSignsOtherBrowsersOut() throws Exception {
        long id = account("Steve");
        WebSession other = signIn("Steve");
        WebSession session = signIn("Steve");
        String next = "a different long password";

        assertEquals(401, web.changePassword(null, PASSWORD, next, HOME, 0).status());
        assertEquals(401, web.changePassword(session, "nope", next, HOME, 0).status());
        assertFalse(web.changePassword(session, PASSWORD, "short", HOME, 0).ok());
        WebAccounts.Outcome changed = web.changePassword(session, PASSWORD, next, HOME, 0);
        assertEquals(List.of(session.account().playerId()), connections.revoked);
        assertTrue(changed.ok(), changed.message());
        assertTrue(changed.message().contains("1 other browser was signed out"), changed.message());
        assertTrue(hasher.verify(next, store.find("steve").orElseThrow().passwordHash()));
        assertEquals(1, store.countWebSessions(id, System.currentTimeMillis()));
        assertTrue(other.id() != session.id());
    }

    /** Makes a different well-formed token from one, for checking that only the exact token works. */
    private static final class InviteTokensForTest {
        static String other(String token) {
            char last = token.charAt(token.length() - 1);
            return token.substring(0, token.length() - 1) + (last == 'A' ? 'B' : 'A');
        }
    }
}
