package dev.tkkr.crackauth.velocity.storage;

import dev.tkkr.crackauth.common.Usernames;
import dev.tkkr.crackauth.velocity.TestSupport;
import dev.tkkr.crackauth.velocity.security.AddressPrefix;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SqlAccountStoreTest {
    private final SqlAccountStore store = TestSupport.store();

    private static byte[] ip(String text) throws Exception {
        return AddressPrefix.canonical(InetAddress.getByName(text));
    }

    @Test
    void retiredIdsAreNeverReassignedEvenAfterRenameAndRestart() throws Exception {
        long id = TestSupport.account(store, "Steve", "hash", Account.Status.ACTIVE);
        store.rename(id, "Alex");
        assertTrue(store.delete("alex"));
        store.migrate();
        long next = TestSupport.account(store, "Steve", "hash", Account.Status.ACTIVE);
        var player = store.findById(next).orElseThrow().playerId();
        assertNotEquals(Usernames.offlineId("Steve"), player);
        assertTrue(Usernames.isOfflineId(player));
    }

    @Test
    void banningClearsAccessEvenIfImmediatelyUnbanned() throws Exception {
        long id = TestSupport.account(store, "Steve", "hash", Account.Status.ACTIVE);
        byte[] address = ip("203.0.113.7");
        store.createGrant(id, 0, address, 100, 0);
        store.rememberLogin(id, 0, address, 100, 0);
        store.createWebSession("a".repeat(64), id, 0, 100, true, null, null, 0);
        store.setStatus("steve", Account.Status.DISABLED);
        store.setStatus("steve", Account.Status.ACTIVE);
        assertFalse(store.consumeGrant(id, address, Arrays::equals, 1));
        assertFalse(store.loginRemembered(id, address, Arrays::equals, 1));
        assertEquals(0, store.countWebSessions(id, 1));
        assertThrows(StoreException.class, () -> store.rememberLogin(id, 0, address, 100, 1));
        assertThrows(StoreException.class, () -> store.createGrant(id, 0, address, 100, 1));
        assertThrows(StoreException.class, () ->
                store.createWebSession("b".repeat(64), id, 0, 100, true, null, null, 1));
    }

    @Test
    void rehashPreservesAccessAndCannotOverwriteANewerPassword() throws Exception {
        long id = TestSupport.account(store, "Steve", "old", Account.Status.ACTIVE);
        Account original = store.findById(id).orElseThrow();
        byte[] address = ip("203.0.113.7");
        store.createGrant(id, 0, address, 100, 0);
        store.rememberLogin(id, 0, address, 100, 0);
        store.createWebSession("a".repeat(64), id, 0, 100, true, null, null, 0);
        assertTrue(store.rehash(original, "upgraded"));
        assertTrue(store.loginRemembered(id, address, Arrays::equals, 1));
        assertTrue(store.consumeGrant(id, address, Arrays::equals, 1));
        assertEquals(1, store.countWebSessions(id, 1));
        Account upgraded = store.findById(id).orElseThrow();
        assertTrue(store.setPassword(id, "reset"));
        assertFalse(store.rehash(upgraded, "stale"));
        assertEquals(0, store.countWebSessions(id, 1));
        assertEquals("reset", store.findById(id).orElseThrow().passwordHash());
    }

    @Test
    void migratingTwiceIsHarmless() throws Exception {
        store.migrate();
        store.migrate();
    }

    @Test
    void anAccountKeepsItsPlayerIdWhenRenamed() throws Exception {
        store.createInvite("r".repeat(64), null, null, "console", 0);
        store.create("Steve", "hash", null, "r".repeat(64), 0);
        store.create("Herobrine", "hash", null, "r".repeat(64), 0);
        Account steve = store.find("steve").orElseThrow();
        assertEquals(Usernames.offlineId("Steve"), steve.playerId());

        assertEquals(AccountStore.RenameResult.RENAMED, store.rename(steve.id(), "Alex"));
        Account alex = store.find("alex").orElseThrow();
        assertEquals(steve.playerId(), alex.playerId());
        assertEquals(steve.passwordHash(), alex.passwordHash());
        assertTrue(store.find("steve").isEmpty());
        assertEquals(alex, store.findById(steve.id()).orElseThrow());

        assertEquals(AccountStore.RenameResult.NAME_TAKEN, store.rename(steve.id(), "herobrine"));
        assertEquals(AccountStore.RenameResult.NOT_FOUND, store.rename(999, "Nobody"));
        assertEquals(AccountStore.RenameResult.RENAMED, store.rename(steve.id(), "ALEX"));
        assertEquals("ALEX", store.find("alex").orElseThrow().username());
    }

    @Test
    void aNameFreedByARenameGetsAFreshPlayerId() throws Exception {
        store.createInvite("f".repeat(64), null, null, "console", 0);
        store.create("Steve", "hash", null, "f".repeat(64), 0);
        store.rename(store.find("steve").orElseThrow().id(), "Alex");

        assertEquals(AccountStore.CreateResult.CREATED, store.create("Steve", "hash", null, "f".repeat(64), 0));
        java.util.UUID fresh = store.find("steve").orElseThrow().playerId();
        assertNotEquals(Usernames.offlineId("Steve"), fresh);
        assertEquals(3, fresh.version(), "a fresh id is still an offline-mode identity");
        assertEquals(Usernames.offlineId("Steve"), store.find("alex").orElseThrow().playerId());
    }

    @Test
    void upgradingGivesExistingAccountsTheIdsTheyAlreadyPlayUnder() throws Exception {
        org.h2.jdbcx.JdbcDataSource source = new org.h2.jdbcx.JdbcDataSource();
        source.setURL("jdbc:h2:mem:upgrade" + java.util.UUID.randomUUID().toString().replace("-", "")
                + ";MODE=MariaDB;DB_CLOSE_DELAY=-1;DATABASE_TO_LOWER=TRUE");
        try (java.sql.Connection connection = source.getConnection();
             java.sql.Statement statement = connection.createStatement()) {
            // The tables as schema 1 made them.
            statement.executeUpdate("CREATE TABLE crackauth_schema (version INT NOT NULL)");
            statement.executeUpdate("INSERT INTO crackauth_schema (version) VALUES (1)");
            statement.executeUpdate("CREATE TABLE crackauth_accounts (id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY, "
                    + "username VARCHAR(16) NOT NULL, username_key VARCHAR(16) NOT NULL, "
                    + "password_hash VARCHAR(255) NOT NULL, status VARCHAR(16) NOT NULL, created_at BIGINT NOT NULL, "
                    + "created_address VARCHAR(45) NULL, invite_id BIGINT NULL, last_login_at BIGINT NULL, "
                    + "last_login_address VARCHAR(45) NULL, CONSTRAINT crackauth_accounts_key UNIQUE (username_key))");
            statement.executeUpdate("INSERT INTO crackauth_accounts (username, username_key, password_hash, status, "
                    + "created_at) VALUES ('Steve', 'steve', 'hash', 'ACTIVE', 0), ('alex_99', 'alex_99', 'hash', "
                    + "'ACTIVE', 0)");
        }
        SqlAccountStore upgraded = new SqlAccountStore(source, () -> { }, "crackauth_");
        upgraded.migrate();
        upgraded.migrate();

        assertEquals(Usernames.offlineId("Steve"), upgraded.find("steve").orElseThrow().playerId());
        assertEquals(Usernames.offlineId("alex_99"), upgraded.find("alex_99").orElseThrow().playerId());
        try (java.sql.Connection connection = source.getConnection();
             java.sql.Statement statement = connection.createStatement();
             java.sql.ResultSet rows = statement.executeQuery("SELECT MAX(version) FROM crackauth_schema")) {
            rows.next();
            assertEquals(4, rows.getInt(1));
        }
    }

    @Test
    void createsAndFindsAccountsWithoutRegardToCase() throws Exception {
        store.createInvite("a".repeat(64), null, null, "console", 0);
        assertEquals(AccountStore.CreateResult.CREATED,
                store.create("Steve", "hash", "203.0.113.7", "a".repeat(64), 1000));

        Account account = store.find("steve").orElseThrow();
        assertEquals("Steve", account.username());
        assertEquals(Account.Status.ACTIVE, account.status());
        assertEquals("203.0.113.7", account.createdAddress());
        assertEquals(store.findInvite("a".repeat(64)).orElseThrow().id(), account.inviteId());
        assertEquals(AccountStore.CreateResult.NAME_TAKEN,
                store.create("STEVE", "hash", null, "a".repeat(64), 1000));
    }

    @Test
    void anInviteCreatesAtMostItsUses() throws Exception {
        store.createInvite("b".repeat(64), 2, null, "console", 0);

        assertEquals(AccountStore.CreateResult.CREATED, store.create("Alex", "hash", null, "b".repeat(64), 1));
        assertEquals(AccountStore.CreateResult.CREATED, store.create("Herobrine", "hash", null, "b".repeat(64), 2));
        assertEquals(AccountStore.CreateResult.INVITE_INVALID, store.create("Notch", "hash", null, "b".repeat(64), 3));
        Invite invite = store.findInvite("b".repeat(64)).orElseThrow();
        assertEquals(2, invite.uses());
        assertEquals(0, invite.usesLeft());
        assertFalse(invite.usable(3));
    }

    @Test
    void aTakenNameDoesNotSpendTheInvite() throws Exception {
        store.createInvite("c".repeat(64), 5, null, "console", 0);
        store.create("Alex", "hash", null, "c".repeat(64), 0);

        assertEquals(AccountStore.CreateResult.NAME_TAKEN, store.create("alex", "hash", null, "c".repeat(64), 1));
        assertEquals(1, store.findInvite("c".repeat(64)).orElseThrow().uses());
    }

    @Test
    void expiredRevokedAndUnknownInvitesCreateNothing() throws Exception {
        store.createInvite("d".repeat(64), 5, 100L, "console", 0);
        long revoked = store.createInvite("e".repeat(64), null, null, "console", 0);

        assertEquals(AccountStore.CreateResult.INVITE_INVALID, store.create("Alex", "hash", null, "d".repeat(64), 100));
        assertTrue(store.revokeInvite(revoked, 5));
        assertFalse(store.revokeInvite(revoked, 6));
        assertEquals(AccountStore.CreateResult.INVITE_INVALID, store.create("Alex", "hash", null, "e".repeat(64), 10));
        assertEquals(AccountStore.CreateResult.INVITE_INVALID, store.create("Alex", "hash", null, "f".repeat(64), 10));
        assertTrue(store.find("alex").isEmpty());
    }

    @Test
    void listsUsableInvitesNewestFirst() throws Exception {
        long first = store.createInvite("1".repeat(64), null, null, "console", 0);
        long second = store.createInvite("2".repeat(64), 1, 1_000L, "admin", 0);
        long used = store.createInvite("3".repeat(64), 1, null, "console", 0);
        store.create("Alex", "hash", null, "3".repeat(64), 1);
        store.createInvite("4".repeat(64), null, 50L, "console", 0);

        assertEquals(java.util.List.of(second, first),
                store.usableInvites(100, 10).stream().map(Invite::id).toList());
        assertFalse(store.usableInvites(100, 10).stream().anyMatch(invite -> invite.id() == used));
    }

    @Test
    void changesStatus() throws Exception {
        TestSupport.account(store, "Steve", "hash", Account.Status.ACTIVE);

        assertTrue(store.setStatus("steve", Account.Status.DISABLED));
        assertEquals(Account.Status.DISABLED, store.find("steve").orElseThrow().status());
        assertTrue(store.setStatus("steve", Account.Status.ACTIVE));
        assertEquals(Account.Status.ACTIVE, store.find("steve").orElseThrow().status());
        assertFalse(store.setStatus("nobody", Account.Status.DISABLED));
    }

    @Test
    void grantsWorkOnceFromTheirNetworkUntilTheyExpire() throws Exception {
        TestSupport.account(store, "Steve", "hash", Account.Status.ACTIVE);
        long id = store.find("steve").orElseThrow().id();
        AddressPrefix prefix = new AddressPrefix(32, 64);
        store.createGrant(id, 0, ip("203.0.113.7"), 1_000, 0);

        assertFalse(store.consumeGrant(id, ip("203.0.113.8"), prefix::matches, 10));
        assertFalse(store.consumeGrant(id, ip("203.0.113.7"), prefix::matches, 1_000));
        assertTrue(store.consumeGrant(id, ip("203.0.113.7"), prefix::matches, 999));
        assertFalse(store.consumeGrant(id, ip("203.0.113.7"), prefix::matches, 999));

        store.createGrant(id, 0, ip("2001:db8:1:2::1"), 1_000, 0);
        assertTrue(store.consumeGrant(id, ip("2001:db8:1:2:ffff::5"), prefix::matches, 10));
    }

    @Test
    void grantsBelongToOneAccount() throws Exception {
        TestSupport.account(store, "Steve", "hash", Account.Status.ACTIVE);
        TestSupport.account(store, "Alex", "hash", Account.Status.ACTIVE);
        long steve = store.find("steve").orElseThrow().id();
        long alex = store.find("alex").orElseThrow().id();
        store.createGrant(steve, 0, ip("203.0.113.7"), 1_000, 0);

        assertFalse(store.consumeGrant(alex, ip("203.0.113.7"), Arrays::equals, 10));
        assertTrue(store.consumeGrant(steve, ip("203.0.113.7"), Arrays::equals, 10));
    }

    @Test
    void changingThePasswordRevokesGrants() throws Exception {
        TestSupport.account(store, "Steve", "old", Account.Status.ACTIVE);
        long id = store.find("steve").orElseThrow().id();
        store.createGrant(id, 0, ip("203.0.113.7"), 1_000, 0);

        assertTrue(store.setPassword(id, "new"));
        assertEquals("new", store.find("steve").orElseThrow().passwordHash());
        assertFalse(store.consumeGrant(id, ip("203.0.113.7"), Arrays::equals, 10));
    }

    @Test
    void deletingRemovesTheAccountAndItsGrants() throws Exception {
        TestSupport.account(store, "Steve", "hash", Account.Status.ACTIVE);
        long id = store.find("steve").orElseThrow().id();
        store.createGrant(id, 0, ip("203.0.113.7"), 1_000, 0);

        assertTrue(store.delete("steve"));
        assertTrue(store.find("steve").isEmpty());
        assertFalse(store.delete("steve"));
        assertFalse(store.consumeGrant(id, ip("203.0.113.7"), Arrays::equals, 10));
    }

    @Test
    void recordsLogins() throws Exception {
        TestSupport.account(store, "Steve", "hash", Account.Status.ACTIVE);
        long id = store.find("steve").orElseThrow().id();

        store.recordLogin(id, "203.0.113.7", 77);
        Account account = store.find("steve").orElseThrow();
        assertEquals(77L, account.lastLoginAt());
        assertEquals("203.0.113.7", account.lastLoginAddress());
    }

    @Test
    void purgeRemovesExpiredGrantsButKeepsInvites() throws Exception {
        long id = TestSupport.account(store, "Steve", "hash", Account.Status.ACTIVE);
        store.createGrant(id, 0, ip("203.0.113.7"), 100, 0);
        store.createInvite("9".repeat(64), 1, 100L, "console", 0);

        store.purge(200);
        assertFalse(store.consumeGrant(id, ip("203.0.113.7"), Arrays::equals, 50));
        assertTrue(store.findInvite("9".repeat(64)).isPresent());
    }

    @Test
    void storesBrowserSessionsByTokenHash() throws Exception {
        long id = TestSupport.account(store, "Steve", "hash", Account.Status.ACTIVE);
        long session = store.createWebSession("a".repeat(64), id, 0, 1000, true, "203.0.113.7", "x".repeat(400), 10);
        long other = store.createWebSession("b".repeat(64), id, 0, 1000, false, null, null, 10);

        WebSession found = store.findWebSession("a".repeat(64), 500).orElseThrow();
        assertEquals(session, found.id());
        assertEquals("Steve", found.account().username());
        assertTrue(found.persistent());
        assertTrue(store.findWebSession("a".repeat(64), 1000).isEmpty());
        assertTrue(store.findWebSession("c".repeat(64), 500).isEmpty());

        store.touchWebSession(session, 2000, 600);
        assertEquals(600, store.findWebSession("a".repeat(64), 500).orElseThrow().lastSeenAt());
        assertEquals(2, store.countWebSessions(id, 500));
        assertEquals(1, store.endWebSessions(id, session));
        assertTrue(store.findWebSession("b".repeat(64), 500).isEmpty());
        store.endWebSession(session);
        assertEquals(0, store.countWebSessions(id, 500));
        assertTrue(other > session);
    }

    @Test
    void deletingAnAccountAndPurgingEndSessions() throws Exception {
        long id = TestSupport.account(store, "Steve", "hash", Account.Status.ACTIVE);
        store.createWebSession("a".repeat(64), id, 0, 1000, true, null, null, 10);
        long alex = TestSupport.account(store, "Alex", "hash", Account.Status.ACTIVE);
        store.createWebSession("b".repeat(64), alex, 0, 100, true, null, null, 10);

        store.purge(500);
        assertTrue(store.findWebSession("b".repeat(64), 50).isEmpty());
        assertTrue(store.delete("steve"));
        assertTrue(store.findWebSession("a".repeat(64), 50).isEmpty());
    }

    @Test
    void protectsPremiumNamesWithoutRegardToCase() throws Exception {
        assertFalse(store.nameProtected("notch"));
        store.protectName("Notch", java.util.UUID.randomUUID(), 1);
        store.protectName("notch", java.util.UUID.randomUUID(), 2);

        assertTrue(store.nameProtected("notch"));
        assertTrue(store.unprotectName("notch"));
        assertFalse(store.nameProtected("notch"));
        assertFalse(store.unprotectName("notch"));
    }

    @Test
    void rememberedLoginsMatchTheirNetworkUntilTheyExpire() throws Exception {
        TestSupport.account(store, "Steve", "hash", Account.Status.ACTIVE);
        TestSupport.account(store, "Alex", "hash", Account.Status.ACTIVE);
        long steve = store.find("steve").orElseThrow().id();
        long alex = store.find("alex").orElseThrow().id();
        AddressPrefix prefix = new AddressPrefix(32, 64);
        store.rememberLogin(steve, 0, ip("203.0.113.7"), 1_000, 0);
        store.rememberLogin(steve, 0, ip("2001:db8:1:2::1"), 1_000, 0);

        assertTrue(store.loginRemembered(steve, ip("203.0.113.7"), prefix::matches, 999));
        // Unlike a grant, it works more than once.
        assertTrue(store.loginRemembered(steve, ip("203.0.113.7"), prefix::matches, 999));
        assertTrue(store.loginRemembered(steve, ip("2001:db8:1:2:ffff::5"), prefix::matches, 10));
        assertFalse(store.loginRemembered(steve, ip("203.0.113.8"), prefix::matches, 10));
        assertFalse(store.loginRemembered(steve, ip("203.0.113.7"), prefix::matches, 1_000));
        assertFalse(store.loginRemembered(alex, ip("203.0.113.7"), prefix::matches, 10));

        // Logging in again from the same address replaces its row rather than adding one.
        store.rememberLogin(steve, 0, ip("203.0.113.7"), 5_000, 100);
        assertTrue(store.loginRemembered(steve, ip("203.0.113.7"), prefix::matches, 4_000));
        assertEquals(2, store.forgetLogins(steve));
        assertFalse(store.loginRemembered(steve, ip("203.0.113.7"), prefix::matches, 10));
    }

    @Test
    void changingThePasswordOrDeletingTheAccountForgetsRememberedLogins() throws Exception {
        TestSupport.account(store, "Steve", "hash", Account.Status.ACTIVE);
        long steve = store.find("steve").orElseThrow().id();
        AddressPrefix prefix = new AddressPrefix(32, 64);
        store.rememberLogin(steve, 0, ip("203.0.113.7"), 1_000, 0);
        store.setPassword(steve, "other");
        assertFalse(store.loginRemembered(steve, ip("203.0.113.7"), prefix::matches, 10));

        store.rememberLogin(steve, 1, ip("203.0.113.7"), 1_000, 0);
        store.delete("steve");
        assertFalse(store.loginRemembered(steve, ip("203.0.113.7"), prefix::matches, 10));
    }

    @Test
    void anAccountKeepsOnlyItsNewestRememberedLogins() throws Exception {
        TestSupport.account(store, "Steve", "hash", Account.Status.ACTIVE);
        long steve = store.find("steve").orElseThrow().id();
        AddressPrefix prefix = new AddressPrefix(32, 64);
        for (int i = 1; i <= 25; i++) {
            store.rememberLogin(steve, 0, ip("198.51.100." + i), 1_000, i);
        }
        assertFalse(store.loginRemembered(steve, ip("198.51.100.5"), prefix::matches, 30));
        assertTrue(store.loginRemembered(steve, ip("198.51.100.6"), prefix::matches, 30));
        assertTrue(store.loginRemembered(steve, ip("198.51.100.25"), prefix::matches, 30));
        assertEquals(20, store.forgetLogins(steve));
    }
}
