package dev.tkkr.crackauth.velocity.gate;

import dev.tkkr.crackauth.common.Usernames;
import dev.tkkr.crackauth.velocity.TestSupport;
import dev.tkkr.crackauth.velocity.config.Settings;
import dev.tkkr.crackauth.velocity.storage.Account;
import org.junit.jupiter.api.Test;

import java.net.Inet6Address;
import java.net.InetSocketAddress;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SessionsTest {
    private static final Settings settings = TestSupport.settings(config -> { });
    private static final byte[] HOME = {(byte) 203, 0, 113, 7};

    private static Account account(String name) {
        return new Account(1, Usernames.offlineId(name), name, "hash", Account.Status.ACTIVE, 0, null, null, null,
                null, 0);
    }

    @Test
    void denyingARequestKeepsTheConnectionLockedAndStopsAllLaterDecisions() {
        var sessions = new Sessions();
        var account = account("Steve");
        sessions.expect(new JoinGate.Offline(account, HOME, "203.0.113.7/32", false, settings.join()), 1234, 0);
        var session = sessions.start(TestSupport.player("Steve", HOME), settings.join(), 1).orElseThrow();
        assertTrue(sessions.deny(session));
        assertTrue(sessions.byCode(session.displayCode()).isEmpty());
        assertFalse(sessions.deny(session));
        assertFalse(sessions.authenticated(session, session.joinedAt()));
        assertFalse(session.authenticated());
    }

    @Test
    void aRenamedAccountPlaysUnderItsOwnIdNotOneFromItsName() {
        Sessions sessions = new Sessions();
        UUID kept = Usernames.offlineId("Steve");
        Account renamed = new Account(1, kept, "Alex", "hash", Account.Status.ACTIVE, 0, null, null, null, null, 0);
        sessions.expect(new JoinGate.Offline(renamed, HOME, "203.0.113.7/32", false, settings.join()), 1234, 0);

        var remote = TestSupport.player(kept, "Alex", HOME, 1234).getRemoteAddress();
        assertEquals(kept, sessions.expectedId("Alex", remote, 1).orElseThrow());
        assertTrue(sessions.expectedId("alex", remote, 1).isEmpty());
        assertTrue(sessions.expectedId("Alex", remote, 40_000).isEmpty());
        // The id another plugin or Velocity would calculate from the name is refused.
        assertTrue(sessions.start(TestSupport.player("Alex", HOME), settings.join(), 1).isEmpty());
        sessions.expect(new JoinGate.Offline(renamed, HOME, "203.0.113.7/32", false, settings.join()), 1234, 0);
        assertEquals(kept, sessions.start(TestSupport.player(kept, "Alex", HOME, 1234), settings.join(), 1).orElseThrow().player());
    }

    private static Sessions.Session start(Sessions sessions, String name) {
        sessions.expect(new JoinGate.Offline(account(name), HOME, "203.0.113.7/32", false, settings.join()), 1234, 0);
        return sessions.start(TestSupport.player(name, HOME), settings.join(), 1).orElseThrow();
    }

    @Test
    void onlyTheGatesDecisionStartsASession() {
        Sessions sessions = new Sessions();
        assertTrue(sessions.start(TestSupport.player("Steve", HOME), settings.join(), 0).isEmpty());

        sessions.expect(new JoinGate.Offline(account("Steve"), HOME, "203.0.113.7/32", false, settings.join()), 1234, 0);
        assertTrue(sessions.start(TestSupport.player("Steve", new byte[]{1, 2, 3, 4}), settings.join(), 1).isEmpty());
        sessions.expect(new JoinGate.Offline(account("Steve"), HOME, "203.0.113.7/32", false, settings.join()), 1234, 0);
        assertTrue(sessions.start(TestSupport.player("steve", HOME), settings.join(), 1).isEmpty());
        sessions.expect(new JoinGate.Offline(account("Steve"), HOME, "203.0.113.7/32", false, settings.join()), 1234, 0);
        assertTrue(sessions.start(TestSupport.player("Steve", HOME), settings.join(), 40_000).isEmpty());
    }

    @Test
    void aLockedSessionCanBeFoundByItsCodeInAnyForm() {
        Sessions sessions = new Sessions();
        Sessions.Session session = start(sessions, "Steve");

        assertEquals(8, session.code().length());
        assertTrue(session.code().matches("[BCDFGHJKLMNPQRSTVWXZ]{8}"), session.code());
        assertEquals(session.code().substring(0, 4) + "-" + session.code().substring(4), session.displayCode());
        assertEquals(session, sessions.byCode(session.displayCode()).orElseThrow());
        assertEquals(session, sessions.byCode(session.code().toLowerCase()).orElseThrow());
        assertEquals(session, sessions.byCode(" " + session.displayCode() + " ").orElseThrow());
        assertTrue(sessions.byCode("AEIOUAEI").isEmpty());
        assertTrue(sessions.byCode(null).isEmpty());
    }

    @Test
    void loginCompletionAndTimeoutUseOneDeadlineAndOneDecision() {
        Sessions sessions = new Sessions();
        var late = start(sessions, "Steve");
        assertEquals(late.joinedAt() + settings.join().loginTimeout().toMillis(), late.expiresAt());
        assertFalse(sessions.authenticated(late, late.expiresAt()));
        assertTrue(sessions.deny(late));
        assertTrue(sessions.locked(late.player()));
        var onTime = start(sessions, "Alex");
        assertTrue(sessions.authenticated(onTime, onTime.expiresAt() - 1));
        assertFalse(sessions.deny(onTime));
    }

    @Test
    void mappedIpv4UsesTheSamePendingDecisionAndStillChecksThePort() throws Exception {
        var sessions = new Sessions();
        var account = account("Steve");
        sessions.expect(new JoinGate.Offline(account, HOME, "n", false, settings.join()), 1234, 0);
        byte[] mapped = new byte[16];
        mapped[10] = mapped[11] = (byte) 0xff;
        System.arraycopy(HOME, 0, mapped, 12, HOME.length);
        var address = Inet6Address.getByAddress(null, mapped, -1);
        assertTrue(sessions.expectedId("Steve", new InetSocketAddress(address, 1235), 1).isEmpty());
        assertEquals(account.playerId(), sessions.expectedId("Steve", new InetSocketAddress(address, 1234), 1).orElseThrow());
    }

    @Test
    void overlappingJoinsKeepTheirOwnDecisionsAndOnlyTheOwnerCanUseTheSession() {
        var sessions = new Sessions();
        var account = account("Steve");
        var first = TestSupport.player("Steve", HOME);
        var next = TestSupport.player(account.playerId(), "Steve", HOME, 1235);
        sessions.expect(new JoinGate.Offline(account, HOME, "n", false, settings.join()), 1234, 0);
        assertTrue(sessions.expectedId("Steve", next.getRemoteAddress(), 1).isEmpty());
        sessions.expect(new JoinGate.Offline(account, HOME, "n", true, settings.join()), 1235, 1);
        var locked = sessions.start(first, settings.join(), 2).orElseThrow();
        assertFalse(locked.authenticated());
        assertTrue(sessions.get(next).isEmpty());
        sessions.end(locked);
        var remembered = sessions.start(next, settings.join(), 3).orElseThrow();
        assertTrue(remembered.authenticated());
        assertTrue(sessions.get(first).isEmpty());
        assertEquals(remembered, sessions.get(next).orElseThrow());
    }

    @Test
    void overlappingConnectionsCannotReplaceOrEndAnotherSession() {
        Sessions sessions = new Sessions();
        Sessions.Session first = start(sessions, "Steve");
        sessions.expect(new JoinGate.Offline(account("Steve"), HOME, "n", false, settings.join()), 1234, 0);
        assertTrue(sessions.start(TestSupport.player(first.player(), "Steve", HOME, 1234), settings.join(), 1).isEmpty());
        sessions.end(first);
        Sessions.Session next = start(sessions, "Steve");
        sessions.end(first);
        assertFalse(sessions.authenticated(first, first.joinedAt()));
        assertTrue(sessions.authenticated(next, next.joinedAt()));
        assertFalse(sessions.authenticated(next, next.joinedAt()));
    }

    @Test
    void aCodeStopsWorkingOnceTheSessionLogsInOrEnds() {
        Sessions sessions = new Sessions();
        Sessions.Session first = start(sessions, "Steve");
        sessions.authenticated(first, first.joinedAt());
        assertTrue(first.authenticated());
        assertTrue(sessions.byCode(first.code()).isEmpty());
        assertFalse(sessions.locked(first.player()));

        Sessions.Session second = start(sessions, "Alex");
        sessions.end(second);
        assertTrue(sessions.byCode(second.code()).isEmpty());
    }

    @Test
    void codesAreRandom() {
        Sessions sessions = new Sessions();
        Set<String> codes = new HashSet<>();
        for (int i = 0; i < 200; i++) {
            String name = "Player" + i;
            Sessions.Session session = start(sessions, name);
            codes.add(session.code());
            sessions.end(session);
        }
        assertEquals(200, codes.size());
    }

    @Test
    void normalizesOnlyWellFormedCodes() {
        assertEquals("BCDFGHJK", Sessions.normalizeCode("bcdf-ghjk"));
        assertNull(Sessions.normalizeCode("BCDF-GHJ"));
        assertNull(Sessions.normalizeCode("BCDF-GHJKL"));
        assertNull(Sessions.normalizeCode("BCDF-GHJ1"));
        assertNull(Sessions.normalizeCode("x".repeat(100)));
    }

    @Test
    void promptsAreRepeatedAtMostEveryTenSeconds() {
        Sessions sessions = new Sessions();
        Sessions.Session session = start(sessions, "Steve");
        assertTrue(session.prompt(100_000));
        assertFalse(session.prompt(105_000));
        assertTrue(session.prompt(110_001));
    }

    @Test
    void aRememberedLoginStartsTheSessionLoggedIn() {
        Sessions sessions = new Sessions();
        Account steve = account("Steve");
        sessions.expect(new JoinGate.Offline(steve, HOME, "203.0.113.7/32", true, settings.join()), 1234, 0);
        Sessions.Session session = sessions.start(TestSupport.player("Steve", HOME), settings.join(), 1).orElseThrow();

        assertTrue(session.authenticated());
        assertTrue(session.remembered());
        assertFalse(sessions.locked(steve.playerId()));
        assertTrue(sessions.byCode(session.code()).isEmpty());
        assertTrue(session.greet());
        assertFalse(session.greet());

        sessions.end(session);
        sessions.expect(new JoinGate.Offline(steve, HOME, "203.0.113.7/32", false, settings.join()), 1234, 0);
        Sessions.Session asked = sessions.start(TestSupport.player("Steve", HOME), settings.join(), 1).orElseThrow();
        assertFalse(asked.authenticated());
        assertFalse(asked.remembered());
    }
}
