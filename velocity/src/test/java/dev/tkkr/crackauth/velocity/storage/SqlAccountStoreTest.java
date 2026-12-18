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
    void resetLinksExpireAndReplacementAndRevocationInvalidateOutstandingLinks() throws Exception {
        long id = TestSupport.account(store, "Steve", "old", Account.Status.ACTIVE);
        String first = "a".repeat(64);
        String next = "b".repeat(64);
        Account original = store.issueReset("steve", first, 100).orElseThrow();
        assertTrue(store.findReset(first, 99).isPresent());
        assertTrue(store.findReset(first, 100).isEmpty());
        assertFalse(store.redeemReset(original, first, "expired"));
        store.purge(100);
        assertTrue(store.findReset(first, 0).isEmpty());

        store.issueReset("steve", first, Long.MAX_VALUE);
        store.issueReset("steve", next, Long.MAX_VALUE);
        assertFalse(store.redeemReset(original, first, "replaced"));
        assertEquals(original, store.findReset(next, 1).orElseThrow());
        store.revokeAccess(id);
        assertTrue(store.findReset(next, 1).isEmpty());
        store.issueReset("steve", first, Long.MAX_VALUE);
        store.changeStatus("steve", Account.Status.DISABLED);
        assertTrue(store.issueReset("steve", next, Long.MAX_VALUE).isEmpty());
        store.changeStatus("steve", Account.Status.ACTIVE);
        assertTrue(store.findReset(first, 1).isEmpty());
        store.issueReset("steve", first, Long.MAX_VALUE);
        store.changePassword(id, "changed", store.findById(id).orElseThrow().authVersion(), null);
        assertTrue(store.findReset(first, 1).isEmpty());
        store.issueReset("steve", next, Long.MAX_VALUE);
        assertTrue(store.deleteAccount("steve").isPresent());
        TestSupport.account(store, "Steve", "another", Account.Status.ACTIVE);
        assertTrue(store.findReset(next, 1).isEmpty());
    }

    @Test
    void failedUpdateRollsBackTokenConsumptionAndRenameRequiresANewPolicyCheck() throws Exception {
        long id = TestSupport.account(store, "Steve", "old", Account.Status.ACTIVE);
        String hash = "a".repeat(64);
        Account before = store.issueReset("steve", hash, Long.MAX_VALUE).orElseThrow();
        assertThrows(StoreException.class, () -> store.redeemReset(before, hash, null));
        assertEquals(before, store.findReset(hash, 1).orElseThrow());
        store.rename(store.findById(id).orElseThrow(), "Alex");
        assertFalse(store.redeemReset(before, hash, "stale"));
        Account renamed = store.findReset(hash, 1).orElseThrow();
        assertEquals("Alex", renamed.username());
        assertTrue(store.redeemReset(renamed, hash, "updated"));
    }

    @Test
    void onlyOneConcurrentResetCanChangeThePasswordAndRevokeAccess() throws Exception {
        long id = TestSupport.account(store, "Steve", "old", Account.Status.ACTIVE);
        String hash = "a".repeat(64);
        Account original = store.issueReset("steve", hash, Long.MAX_VALUE).orElseThrow();
        byte[] address = ip("203.0.113.7");
        store.createGrant(id, 0, address, Long.MAX_VALUE, 0);
        store.rememberLogin(id, 0, address, new AddressPrefix(32, 64), Long.MAX_VALUE, 0);
        store.createWebSession("b".repeat(64), id, 0, Long.MAX_VALUE, true, null, null, 0);
        var start = new java.util.concurrent.CyclicBarrier(2);
        try (var pool = java.util.concurrent.Executors.newFixedThreadPool(2)) {
            var left = pool.submit(() -> {
                start.await();
                return store.redeemReset(original, hash, "left");
            });
            var right = pool.submit(() -> {
                start.await();
                return store.redeemReset(original, hash, "right");
            });
            assertNotEquals(left.get(), right.get());
            Account current = store.findById(id).orElseThrow();
            assertEquals(left.get() ? "left" : "right", current.passwordHash());
            assertEquals(1, current.authVersion());
        }
        assertFalse(store.loginRemembered(id, address, Arrays::equals, 1));
        assertFalse(store.consumeGrant(id, address, Arrays::equals, 1));
        assertEquals(0, store.countWebSessions(id, 1));
        assertTrue(store.findReset(hash, 1).isEmpty());
    }

    @Test
    void retiredIdsAreNeverReassignedEvenAfterRenameAndRestart() throws Exception {
        long id = TestSupport.account(store, "Steve", "hash", Account.Status.ACTIVE);
        store.rename(store.findById(id).orElseThrow(), "Alex");
        assertTrue(store.deleteAccount("alex").isPresent());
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
        store.rememberLogin(id, 0, address, new AddressPrefix(32, 64), 100, 0);
        store.createWebSession("a".repeat(64), id, 0, 100, true, null, null, 0);
        store.changeStatus("steve", Account.Status.DISABLED);
        store.changeStatus("steve", Account.Status.ACTIVE);
        assertFalse(store.consumeGrant(id, address, Arrays::equals, 1));
        assertFalse(store.loginRemembered(id, address, Arrays::equals, 1));
        assertEquals(0, store.countWebSessions(id, 1));
        assertThrows(StoreException.class, () -> store.rememberLogin(id, 0, address, new AddressPrefix(32, 64), 100, 1));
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
        store.rememberLogin(id, 0, address, new AddressPrefix(32, 64), 100, 0);
        store.createWebSession("a".repeat(64), id, 0, 100, true, null, null, 0);
        assertTrue(store.rehash(original, "upgraded"));
        assertTrue(store.loginRemembered(id, address, Arrays::equals, 1));
        assertTrue(store.consumeGrant(id, address, Arrays::equals, 1));
        assertEquals(1, store.countWebSessions(id, 1));
        Account upgraded = store.findById(id).orElseThrow();
        assertTrue(store.changePassword(id, "reset", store.findById(id).orElseThrow().authVersion(), null) != null);
        assertFalse(store.rehash(upgraded, "stale"));
        assertEquals(0, store.countWebSessions(id, 1));
        assertEquals("reset", store.findById(id).orElseThrow().passwordHash());
    }

    @Test
    void revocationIsScopedToAccountTypeAndActiveRow() throws Exception {
        long id = TestSupport.account(store, "Steve", "hash", Account.Status.ACTIVE);
        long other = TestSupport.account(store, "Alex", "hash", Account.Status.ACTIVE);
        var prefix = new AddressPrefix(24, 64);
        byte[] home = ip("203.0.113.7");
        store.rememberLogin(id, 0, home, new AddressPrefix(32, 64), 500, 1);
        store.createGrant(id, 0, home, 500, 1);
        store.createWebSession("a".repeat(64), id, 0, 10, false, null, null, 1);
        assertEquals(2, store.access(id, prefix, 10).size());
        for (var entry : store.access(id, prefix, 10)) {
            assertEquals("203.0.113.0/24", entry.address());
            assertFalse(store.revokeOne(other, entry.kind(), entry.id(), prefix, 10));
            assertTrue(store.revokeOne(id, entry.kind(), entry.id(), prefix, 10));
            assertFalse(store.revokeOne(id, entry.kind(), entry.id(), prefix, 10));
        }
        assertFalse(store.loginRemembered(id, home, prefix::matches, 11));
        assertFalse(store.consumeGrant(id, home, prefix::matches, 11));
        store.createGrant(id, 0, home, 500, 20);
        assertTrue(store.consumeGrant(id, home, prefix::matches, 21));
        assertTrue(store.access(id, prefix, 22).isEmpty());
    }

    @Test
    void auditPaginationRetentionAndNameReuseRespectAccountIdentity() throws Exception {
        long id = TestSupport.account(store, "Steve", "hash", Account.Status.ACTIVE);
        for (int i = 0; i < 25; i++) {
            store.appendAudit(new Audit(0, i, id, "game", "Steve", "game-browser", 200, "127.0.0.1"));
        }
        var page = store.audit(id, 0, Long.MAX_VALUE, 20);
        assertEquals(20, page.size());
        assertEquals(24, page.getFirst().time());
        assertEquals(5, store.audit(id, 0, page.getLast().id(), 20).size());
        assertTrue(store.deleteAccount("steve").isPresent());
        long next = TestSupport.account(store, "Steve", "hash", Account.Status.ACTIVE);
        assertTrue(store.audit(next, 0, Long.MAX_VALUE, 20).isEmpty());
        store.purgeAudit(22);
        assertEquals(3, store.audit(null, 0, Long.MAX_VALUE, 20).size());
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

        assertEquals(AccountStore.RenameResult.RENAMED, store.rename(steve, "Alex"));
        Account alex = store.find("alex").orElseThrow();
        assertEquals(steve.playerId(), alex.playerId());
        assertEquals(steve.passwordHash(), alex.passwordHash());
        assertTrue(store.find("steve").isEmpty());
        assertEquals(alex, store.findById(steve.id()).orElseThrow());

        assertEquals(AccountStore.RenameResult.NAME_TAKEN, store.rename(alex, "herobrine"));
        assertEquals(AccountStore.RenameResult.NOT_FOUND, store.rename(steve, "Nobody"));
        assertEquals(AccountStore.RenameResult.RENAMED, store.rename(alex, "ALEX"));
        assertEquals("ALEX", store.find("alex").orElseThrow().username());
    }

    @Test
    void aNameFreedByARenameGetsAFreshPlayerId() throws Exception {
        store.createInvite("f".repeat(64), null, null, "console", 0);
        store.create("Steve", "hash", null, "f".repeat(64), 0);
        store.rename(store.find("steve").orElseThrow(), "Alex");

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
            assertEquals(7, rows.getInt(1));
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

        assertTrue(store.changeStatus("steve", Account.Status.DISABLED).isPresent());
        assertEquals(Account.Status.DISABLED, store.find("steve").orElseThrow().status());
        assertTrue(store.changeStatus("steve", Account.Status.ACTIVE).isPresent());
        assertEquals(Account.Status.ACTIVE, store.find("steve").orElseThrow().status());
        assertFalse(store.changeStatus("nobody", Account.Status.DISABLED).isPresent());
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

        assertTrue(store.changePassword(id, "new", store.findById(id).orElseThrow().authVersion(), null) != null);
        assertEquals("new", store.find("steve").orElseThrow().passwordHash());
        assertFalse(store.consumeGrant(id, ip("203.0.113.7"), Arrays::equals, 10));
    }

    @Test
    void deletingRemovesTheAccountAndItsGrants() throws Exception {
        TestSupport.account(store, "Steve", "hash", Account.Status.ACTIVE);
        long id = store.find("steve").orElseThrow().id();
        store.createGrant(id, 0, ip("203.0.113.7"), 1_000, 0);

        assertTrue(store.deleteAccount("steve").isPresent());
        assertTrue(store.find("steve").isEmpty());
        assertFalse(store.deleteAccount("steve").isPresent());
        assertFalse(store.consumeGrant(id, ip("203.0.113.7"), Arrays::equals, 10));
    }

    @Test
    void recordsLogins() throws Exception {
        TestSupport.account(store, "Steve", "hash", Account.Status.ACTIVE);
        long id = store.find("steve").orElseThrow().id();

        store.recordLogin(id, "203.0.113.7", 77);
        store.recordLogin(id, "203.0.113.8", 76);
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
        assertTrue(store.revokeOne(id, AccountStore.AccessKind.BROWSER, other, new AddressPrefix(32, 64), 500));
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
        assertTrue(store.deleteAccount("steve").isPresent());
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
        store.rememberLogin(steve, 0, ip("203.0.113.7"), new AddressPrefix(32, 64), 1_000, 0);
        store.rememberLogin(steve, 0, ip("2001:db8:1:2::1"), new AddressPrefix(32, 64), 1_000, 0);

        assertTrue(store.loginRemembered(steve, ip("203.0.113.7"), prefix::matches, 999));
        // Unlike a grant, it works more than once.
        assertTrue(store.loginRemembered(steve, ip("203.0.113.7"), prefix::matches, 999));
        assertTrue(store.loginRemembered(steve, ip("2001:db8:1:2:ffff::5"), prefix::matches, 10));
        assertFalse(store.loginRemembered(steve, ip("203.0.113.8"), prefix::matches, 10));
        assertFalse(store.loginRemembered(steve, ip("203.0.113.7"), prefix::matches, 1_000));
        assertFalse(store.loginRemembered(alex, ip("203.0.113.7"), prefix::matches, 10));

        // Logging in again from the same address replaces its row rather than adding one.
        store.rememberLogin(steve, 0, ip("203.0.113.7"), new AddressPrefix(32, 64), 5_000, 100);
        assertTrue(store.loginRemembered(steve, ip("203.0.113.7"), prefix::matches, 4_000));
        assertEquals(2, store.revokeAccess(steve).remembered());
        assertFalse(store.loginRemembered(steve, ip("203.0.113.7"), prefix::matches, 10));
    }

    @Test
    void changingThePasswordOrDeletingTheAccountForgetsRememberedLogins() throws Exception {
        TestSupport.account(store, "Steve", "hash", Account.Status.ACTIVE);
        long steve = store.find("steve").orElseThrow().id();
        AddressPrefix prefix = new AddressPrefix(32, 64);
        store.rememberLogin(steve, 0, ip("203.0.113.7"), new AddressPrefix(32, 64), 1_000, 0);
        store.changePassword(steve, "other", store.findById(steve).orElseThrow().authVersion(), null);
        assertFalse(store.loginRemembered(steve, ip("203.0.113.7"), prefix::matches, 10));

        store.rememberLogin(steve, 1, ip("203.0.113.7"), prefix, 1_000, 0);
        assertTrue(store.deleteAccount("steve").isPresent());
        assertFalse(store.loginRemembered(steve, ip("203.0.113.7"), prefix::matches, 10));
    }

    @Test
    void anAccountKeepsOnlyItsNewestRememberedLogins() throws Exception {
        TestSupport.account(store, "Steve", "hash", Account.Status.ACTIVE);
        long steve = store.find("steve").orElseThrow().id();
        AddressPrefix prefix = new AddressPrefix(32, 64);
        for (int i = 1; i <= 25; i++) {
            store.rememberLogin(steve, 0, ip("198.51.100." + i), new AddressPrefix(32, 64), 1_000, i);
        }
        assertFalse(store.loginRemembered(steve, ip("198.51.100.5"), prefix::matches, 30));
        assertTrue(store.loginRemembered(steve, ip("198.51.100.6"), prefix::matches, 30));
        assertTrue(store.loginRemembered(steve, ip("198.51.100.25"), prefix::matches, 30));
        assertEquals(20, store.revokeAccess(steve).remembered());
    }

    @Test
    void aValidGrantCanBeOnALaterPageOfNetworks() throws Exception {
        long id = TestSupport.account(store, "Steve", "hash", Account.Status.ACTIVE);
        byte[] home = ip("203.0.113.7");
        store.createGrant(id, 0, home, 500, 1);
        for (int i = 1; i <= 70; i++) {
            store.createGrant(id, 0, ip("198.51.100." + i), 500, i);
        }
        assertTrue(store.consumeGrant(id, home, Arrays::equals, 80));
        assertFalse(store.consumeGrant(id, home, Arrays::equals, 81));
    }

    @Test
    void networkRevocationCoversOverlappingRowsAndPreservesOtherNetworks() throws Exception {
        long id = TestSupport.account(store, "Steve", "hash", Account.Status.ACTIVE);
        var exact = new AddressPrefix(32, 128);
        var prefix = new AddressPrefix(32, 64);
        byte[] a = ip("2001:db8::1");
        byte[] b = ip("2001:db8::2");
        byte[] other = ip("2001:db8:1::1");
        store.rememberLogin(id, 0, a, exact, 600, 1);
        store.rememberLogin(id, 0, b, exact, 500, 2);
        store.rememberLogin(id, 0, other, exact, 700, 3);
        var entries = store.access(id, prefix, 5);
        assertEquals(2, entries.size());
        var home = entries.stream().filter(row -> row.address().equals(prefix.key(a))).findFirst().orElseThrow();
        assertEquals(600, home.expires());
        assertTrue(store.revokeOne(id, home.kind(), home.id(), prefix, 6));
        assertFalse(store.loginRemembered(id, b, prefix::matches, 7));
        assertTrue(store.loginRemembered(id, other, prefix::matches, 7));
        store.rememberLogin(id, 0, a, prefix, 500, 8);
        store.rememberLogin(id, 0, b, prefix, 600, 9);
        assertEquals(2, store.access(id, exact, 10).size());
        assertFalse(store.revokeOne(id, home.kind(), home.id(), prefix, 11));
    }

    @Test
    void renameRejectsConcurrentSignoutAndCaseOnlyChanges() throws Exception {
        long id = TestSupport.account(store, "Steve", "hash", Account.Status.ACTIVE);
        var before = store.findById(id).orElseThrow();
        store.revokeAccess(id);
        assertEquals(AccountStore.RenameResult.STALE, store.rename(before, "Alex"));
        var current = store.findById(id).orElseThrow();
        assertEquals(AccountStore.RenameResult.RENAMED, store.rename(current, "STEVE"));
        assertEquals(AccountStore.RenameResult.STALE, store.rename(current, "Alex"));
        assertEquals("STEVE", store.findById(id).orElseThrow().username());
    }
}
