package dev.tkkr.crackauth.velocity.gate;

import dev.tkkr.crackauth.common.Usernames;
import dev.tkkr.crackauth.velocity.TestSupport;
import dev.tkkr.crackauth.velocity.config.Settings;
import dev.tkkr.crackauth.velocity.security.Lockouts;
import dev.tkkr.crackauth.velocity.security.PasswordHasher;
import dev.tkkr.crackauth.velocity.storage.Account;
import dev.tkkr.crackauth.velocity.storage.SqlAccountStore;
import org.junit.jupiter.api.Test;

import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PasswordLoginTest {
    private static final byte[] HOME = {(byte) 203, 0, 113, 7};

    private final SqlAccountStore store = TestSupport.store();
    private final PasswordHasher hasher = new PasswordHasher(8192, 1, 1);
    private final Lockouts lockouts = new Lockouts(5, Duration.ofMinutes(15));
    private final Settings settings = TestSupport.settings(config -> { });
    private final PasswordLogin login = new PasswordLogin(() -> settings, store, hasher, lockouts);
    private final Sessions sessions = new Sessions();

    private Sessions.Session session(String name, String password, Account.Status status) throws Exception {
        TestSupport.account(store, name, hasher.hash(password), status);
        Account account = store.find(Usernames.key(name)).orElseThrow();
        sessions.expect(new JoinGate.Offline(account, HOME, "203.0.113.7/32", false, settings.join()), 0);
        return sessions.start(Usernames.offlineId(name), name, HOME, settings.join(), 1).orElseThrow();
    }

    @Test
    void acceptsTheRightPassword() throws Exception {
        Sessions.Session session = session("Steve", "correct horse", Account.Status.ACTIVE);

        assertInstanceOf(PasswordLogin.Success.class, login.attempt(session, "correct horse", 10));
    }

    @Test
    void countsWrongPasswordsAndDisconnectsAfterTheLimit() throws Exception {
        Sessions.Session session = session("Steve", "correct horse", Account.Status.ACTIVE);

        assertEquals(2, assertInstanceOf(PasswordLogin.Wrong.class, login.attempt(session, "nope", 10)).remaining());
        assertEquals(1, assertInstanceOf(PasswordLogin.Wrong.class, login.attempt(session, "nope", 10)).remaining());
        assertInstanceOf(PasswordLogin.TooMany.class, login.attempt(session, "nope", 10));
    }

    @Test
    void lockoutsCarryAcrossConnections() throws Exception {
        sessions.end(session("Steve", "correct horse", Account.Status.ACTIVE));
        for (int i = 0; i < 5; i++) {
            lockouts.fail("steve", "203.0.113.7/32", 10);
        }
        Account account = store.find("steve").orElseThrow();
        sessions.expect(new JoinGate.Offline(account, HOME, "203.0.113.7/32", false, settings.join()), 20);
        Sessions.Session again = sessions.start(Usernames.offlineId("Steve"), "Steve", HOME, settings.join(), 20).orElseThrow();

        assertInstanceOf(PasswordLogin.LockedOut.class, login.attempt(again, "correct horse", 20));
    }

    @Test
    void refusesAnAccountBannedWhileConnected() throws Exception {
        Sessions.Session session = session("Steve", "correct horse", Account.Status.ACTIVE);
        store.changeStatus("steve", Account.Status.DISABLED);

        assertInstanceOf(PasswordLogin.AccountGone.class, login.attempt(session, "correct horse", 10));
    }

    @Test
    void upgradesOldHashesAfterALogin() throws Exception {
        Sessions.Session session = session("Steve", "correct horse", Account.Status.ACTIVE);
        assertTrue(store.rehash(store.findById(session.accountId()).orElseThrow(),
                new PasswordHasher(4096, 1, 1).hash("correct horse")));

        assertInstanceOf(PasswordLogin.Success.class, login.attempt(session, "correct horse", 10));
        assertFalse(hasher.needsRehash(store.find("steve").orElseThrow().passwordHash()));
    }

    @Test
    void sessionsOnlyStartForTheNameAndAddressTheGateAllowed() throws Exception {
        TestSupport.account(store, "Steve", "hash", Account.Status.ACTIVE);
        Account account = store.find("steve").orElseThrow();

        sessions.expect(new JoinGate.Offline(account, HOME, "n", false, settings.join()), 0);
        assertTrue(sessions.start(Usernames.offlineId("Alex"), "Alex", HOME, settings.join(), 1).isEmpty());
        sessions.expect(new JoinGate.Offline(account, HOME, "n", false, settings.join()), 0);
        assertTrue(sessions.start(Usernames.offlineId("Steve"), "Steve", new byte[]{1, 2, 3, 4}, settings.join(), 1).isEmpty());
        sessions.expect(new JoinGate.Offline(account, HOME, "n", false, settings.join()), 0);
        assertTrue(sessions.start(Usernames.offlineId("Steve"), "Steve", HOME, settings.join(), 60_000).isEmpty());
        assertTrue(sessions.start(Usernames.offlineId("Steve"), "Steve", HOME, settings.join(), 1).isEmpty());
        sessions.expect(new JoinGate.Offline(account, HOME, "n", false, settings.join()), 0);
        Sessions.Session session = sessions.start(Usernames.offlineId("Steve"), "Steve", HOME, settings.join(), 1).orElseThrow();
        assertTrue(sessions.locked(Usernames.offlineId("Steve")));
        sessions.authenticated(session, session.joinedAt());
        assertFalse(sessions.locked(Usernames.offlineId("Steve")));
    }
}
