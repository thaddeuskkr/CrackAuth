package dev.tkkr.crackauth.velocity.storage;

import dev.tkkr.crackauth.common.Usernames;
import dev.tkkr.crackauth.velocity.config.Settings;
import dev.tkkr.crackauth.velocity.security.AddressPrefix;
import org.junit.jupiter.api.Test;

import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

/** Runs against H2 by default. CI repeats these tests with each production engine and JDBC pool. */
class SqlMigrationTest {
    private final String prefix = "ca" + UUID.randomUUID().toString().replace("-", "").substring(0, 16) + "_";
    private final String url = System.getenv().getOrDefault("CRACKAUTH_TEST_JDBC",
            "jdbc:h2:mem:" + prefix + ";MODE=MariaDB;DATABASE_TO_LOWER=TRUE");
    private final String user = System.getenv().getOrDefault("CRACKAUTH_TEST_DB_USER", "sa");
    private final String password = System.getenv().getOrDefault("CRACKAUTH_TEST_DB_PASSWORD", "");

    private AccountStore open() {
        if (!url.startsWith("jdbc:h2:")) {
            return Databases.open(new Settings.Database(url, user, password, 2, prefix));
        }
        var source = new org.h2.jdbcx.JdbcDataSource();
        source.setURL(url);
        source.setUser(user);
        source.setPassword(password);
        return new SqlAccountStore(source, () -> { }, prefix);
    }

    @Test
    void emptyPrefixQuotesTheReservedSchemaName() throws Exception {
        var source = new org.h2.jdbcx.JdbcDataSource();
        source.setURL("jdbc:h2:mem:" + prefix + ";MODE=MariaDB;DATABASE_TO_LOWER=TRUE");
        try (var store = new SqlAccountStore(source, source.getConnection(), "")) {
            store.migrate();
            store.migrate();
            assertTrue(store.healthy());
        }
    }

    @Test
    void futureSchemaRemainsUntouchedAndBlocksReadsAndWritesUntilRecovery() throws Exception {
        try (var connection = DriverManager.getConnection(url, user, password);
             var sql = connection.createStatement();
             var store = open()) {
            sql.executeUpdate("CREATE TABLE " + prefix + "schema (version INT NOT NULL)");
            sql.executeUpdate("INSERT INTO " + prefix + "schema VALUES (999)");
            assertThrows(StoreException.class, store::migrate);
            assertFalse(store.migrated());
            assertFalse(store.healthy());
            try (var tables = connection.getMetaData().getTables(connection.getCatalog(), null, prefix + "%", null)) {
                assertTrue(tables.next());
                assertEquals(prefix + "schema", tables.getString("TABLE_NAME"));
                assertFalse(tables.next());
            }
            sql.executeUpdate("UPDATE " + prefix + "schema SET version = 1");
            store.migrate();
            assertTrue(store.healthy());
            sql.executeUpdate("UPDATE " + prefix + "schema SET version = 999");
            assertThrows(StoreException.class, store::migrate);
            assertThrows(StoreException.class, () -> store.find("steve"));
            assertThrows(StoreException.class, () -> store.createInvite("a".repeat(64), 1, null, "console", 0));
            assertThrows(StoreException.class, () -> store.revokeAccess(1));
        } finally {
            cleanup();
        }
    }

    @Test
    void interruptedPlayerIdUpgradeRestoresUniqueness() throws Exception {
        try (var connection = DriverManager.getConnection(url, user, password);
             var sql = connection.createStatement();
             var store = open()) {
            sql.executeUpdate("CREATE TABLE " + prefix + "accounts (id BIGINT AUTO_INCREMENT PRIMARY KEY, "
                    + "username VARCHAR(16), player_id CHAR(36))");
            store.migrate();
            store.migrate();
            String insert = "INSERT INTO " + prefix + "accounts (username, player_id) VALUES ('Steve', '"
                    + Usernames.offlineId("Steve") + "')";
            sql.executeUpdate(insert);
            SQLException failure = assertThrows(SQLException.class, () -> sql.executeUpdate(insert));
            assertTrue(failure.getSQLState().startsWith("23"));
        } finally {
            cleanup();
        }
    }

    @Test
    void upgradesLegacyAccountsAndRestoresMissingIndexesOnBothEngines() throws Exception {
        try (var connection = DriverManager.getConnection(url, user, password);
             var sql = connection.createStatement();
             var store = open()) {
            sql.executeUpdate("CREATE TABLE " + prefix + "schema (version INT NOT NULL)");
            sql.executeUpdate("INSERT INTO " + prefix + "schema VALUES (1)");
            sql.executeUpdate("CREATE TABLE " + prefix + "accounts (id BIGINT AUTO_INCREMENT PRIMARY KEY, "
                    + "username VARCHAR(16), username_key VARCHAR(16) UNIQUE, password_hash VARCHAR(255), "
                    + "status VARCHAR(16), created_at BIGINT, created_address VARCHAR(45), invite_id BIGINT, "
                    + "last_login_at BIGINT, last_login_address VARCHAR(45))");
            sql.executeUpdate("INSERT INTO " + prefix + "accounts (username, username_key, password_hash, status, "
                    + "created_at) VALUES ('Steve', 'steve', 'old', 'ACTIVE', 0)");
            store.migrate();
            String table = prefix + "join_grants";
            sql.executeUpdate("DROP INDEX " + table + "_account" + (url.startsWith("jdbc:h2:") ? "" : " ON " + table));
            store.migrate();
            store.migrate();
            assertTrue(store.healthy());
            try (var indexes = connection.getMetaData().getIndexInfo(connection.getCatalog(), null, table, false, false)) {
                boolean found = false;
                while (indexes.next()) {
                    found |= (table + "_account").equalsIgnoreCase(indexes.getString("INDEX_NAME"));
                }
                assertTrue(found);
            }
            Account original = store.find("steve").orElseThrow();
            assertEquals(Usernames.offlineId("Steve"), original.playerId());
            assertEquals(0, original.authVersion());
            var network = new AddressPrefix(24, 64);
            byte[] home = {10, 1, 2, 3};
            store.createGrant(original.id(), 0, home, 100, 1);
            assertTrue(store.consumeGrant(original.id(), home, network::matches, 2));
            assertFalse(store.consumeGrant(original.id(), home, network::matches, 2));
            store.rememberLogin(original.id(), 0, home, network, 100, 1);
            var entry = store.access(original.id(), network, 2).getFirst();
            assertTrue(store.revokeOne(original.id(), entry.kind(), entry.id(), network, 3));
            assertFalse(store.loginRemembered(original.id(), home, network::matches, 4));
            String token = "a".repeat(64);
            store.issueReset("steve", token, Long.MAX_VALUE);
            assertTrue(store.redeemReset(original, token, "new"));
            assertEquals(AccountStore.RenameResult.STALE, store.rename(original, "Alex"));
        } finally {
            cleanup();
        }
    }

    @Test
    void migratedAccountsMustHaveAnExplicitOfflineIdentity() throws Exception {
        try (var connection = DriverManager.getConnection(url, user, password);
             var sql = connection.createStatement();
             var store = open()) {
            store.migrate();
            String token = "a".repeat(64);
            store.createInvite(token, null, null, "console", 1);
            store.create("Steve", "pw", "ip", token, 1);
            var original = store.deleteAccount("steve").orElseThrow();
            store.create("Steve", "pw", "ip", token, 2);
            for (String invalid : List.of("NULL", "'" + UUID.randomUUID() + "'", "'malformed'")) {
                sql.executeUpdate("UPDATE " + prefix + "accounts SET player_id = " + invalid);
                assertThrows(StoreException.class, () -> store.find("steve"));
            }
            sql.executeUpdate("UPDATE " + prefix + "accounts SET player_id = NULL");
            store.migrate();
            var repaired = store.find("steve").orElseThrow();
            assertNotEquals(original.playerId(), repaired.playerId());
            assertTrue(Usernames.isOfflineId(repaired.playerId()));
        } finally {
            cleanup();
        }
    }

    @Test
    void passwordChangeRequiresTheOriginalActiveBrowser() throws Exception {
        try (var connection = DriverManager.getConnection(url, user, password);
             var store = open()) {
            store.migrate();
            String token = "a".repeat(64);
            store.createInvite(token, null, null, "console", 1);
            store.create("Steve", "old", "ip", token, 1);
            long id = store.find("steve").orElseThrow().id();
            long active = store.createWebSession("b".repeat(64), id, 0, Long.MAX_VALUE, true, null, null, 1);
            long expired = store.createWebSession("c".repeat(64), id, 0, 10, true, null, null, 1);
            long revoked = store.createWebSession("d".repeat(64), id, 0, Long.MAX_VALUE, true, null, null, 1);
            store.endWebSession(revoked);
            assertNull(store.changePassword(id, "wrong", 0, revoked));
            assertNull(store.changePassword(id, "wrong", 0, expired));
            assertEquals("old", store.find("steve").orElseThrow().passwordHash());
            assertNotNull(store.changePassword(id, "new", 0, active));
            assertTrue(store.findWebSession("b".repeat(64), 20).isPresent());
        } finally {
            cleanup();
        }
    }

    @Test
    void anInviteThatExpiresDuringSignupDoesNotSpendEitherLimit() throws Exception {
        try (var connection = DriverManager.getConnection(url, user, password);
             var store = open()) {
            store.migrate();
            long started = System.currentTimeMillis() - 1000;
            String token = "a".repeat(64);
            store.createInvite(token, 1, started + 500, "console", started, new Invite.Options(null, null, 1));
            assertEquals(AccountStore.CreateResult.INVITE_INVALID,
                    store.create("Steve", "pw", "ip", token, started, "net"));
            assertEquals(0, store.findInvite(token).orElseThrow().uses());
            assertTrue(store.find("steve").isEmpty());
            try (var sql = connection.createStatement();
                 var rows = sql.executeQuery("SELECT COUNT(*) FROM " + prefix + "invite_networks")) {
                assertTrue(rows.next());
                assertEquals(0, rows.getInt(1));
            }
        } finally {
            cleanup();
        }
    }

    @Test
    void inviteRestrictionsAreAtomicAndCountOnlySuccessfulSignups() throws Exception {
        try (var connection = DriverManager.getConnection(url, user, password);
             var store = open()) {
            store.migrate();
            String restricted = "a".repeat(64), shared = "b".repeat(64);
            var options = new Invite.Options("Steve", "Staff", 1);
            long id = store.createInvite(restricted, 1, null, "owner", 1, options);
            assertEquals(AccountStore.CreateResult.INVITE_INVALID, store.create("steve", "pw", "ip", restricted, 1, "net"));
            assertEquals(AccountStore.CreateResult.INVITE_INVALID, store.create("Steve", "pw", "ip", restricted, 1));
            assertEquals(AccountStore.CreateResult.CREATED, store.create("Steve", "pw", "ip", restricted, 1, "net"));
            var info = store.inviteInfo(id, 0).orElseThrow();
            assertEquals(List.of("Steve"), info.accounts());
            assertEquals(options, info.invite().options());
            store.createInvite(shared, null, null, "owner", 1, new Invite.Options(null, null, 1));
            assertEquals(AccountStore.CreateResult.NAME_TAKEN, store.create("Steve", "pw", "ip", shared, 1, "net"));
            try (var workers = java.util.concurrent.Executors.newFixedThreadPool(2)) {
                var a = workers.submit(() -> store.create("Alice", "pw", "ip", shared, 1, "net"));
                var b = workers.submit(() -> store.create("Alex", "pw", "ip", shared, 1, "net"));
                assertEquals(java.util.Set.of(AccountStore.CreateResult.CREATED, AccountStore.CreateResult.NETWORK_LIMIT),
                        java.util.Set.of(a.get(), b.get()));
            }
            assertEquals(AccountStore.CreateResult.CREATED, store.create("Chris", "pw", "ip", shared, 1, "other"));
            assertEquals(2, store.findInvite(shared).orElseThrow().uses());
        } finally {
            cleanup();
        }
    }

    @Test
    void credentialsAreScopedToTheBrowserAndRevokedOnRecovery() throws Exception {
        try (var connection = DriverManager.getConnection(url, user, password);
             var store = open()) {
            store.migrate();
            String token = "a".repeat(64), browser = "b".repeat(64), code = "c".repeat(64), spare = "d".repeat(64);
            store.createInvite(token, null, null, "console", 1);
            store.create("Alice", "pw", "ip", token, 1);
            store.create("Steve", "pw", "ip", token, 1);
            var alice = store.find("alice").orElseThrow();
            var steve = store.find("steve").orElseThrow();
            long id = alice.id(), version = alice.authVersion();
            store.createWebSession(browser, id, version, Long.MAX_VALUE, false, "ip", "web", 1);
            var session = store.findWebSession(browser, 2).orElseThrow();
            var creds = store.credentials();
            var key = new Credentials.Key(id, new byte[]{0, 1, -1}, new byte[32], new byte[]{1}, 0, "Phone", 1, null);
            assertTrue(creds.add(session, key));
            assertFalse(creds.add(session, key));
            assertEquals("Phone", creds.find(key.id()).orElseThrow().label());
            var use = new Credentials.Use(key, 1);
            assertTrue(store.createWebSession("e".repeat(64), id, version, Long.MAX_VALUE, false, "ip", "web", 2, use) > 0);
            assertEquals(0, store.createWebSession("f".repeat(64), id, version, Long.MAX_VALUE, false, "ip", "web", 3, use));
            var updated = creds.find(key.id()).orElseThrow();
            assertEquals(1, updated.counter());
            assertTrue(creds.remove(session, key.id()));
            assertEquals(0, store.createWebSession("f".repeat(64), id, version, Long.MAX_VALUE, false, "ip", "web", 3,
                    new Credentials.Use(updated, 2)));
            assertTrue(creds.add(session, key));
            assertTrue(creds.replaceCodes(session, List.of(token)));
            assertTrue(creds.replaceCodes(session, List.of(code, spare)));
            assertTrue(creds.recoveryOwner(token).isEmpty());
            assertEquals(id, creds.recoveryOwner(code).orElseThrow().id());
            assertFalse(store.redeemRecovery(steve, code, "wrong"));
            store.issueReset("alice", token, Long.MAX_VALUE);
            assertTrue(store.redeemRecovery(alice, code, "new"));
            assertTrue(store.findReset(token, 3).isEmpty());
            assertTrue(creds.keys(id).isEmpty());
            assertEquals(0, store.countWebSessions(id, 3));
            assertFalse(creds.add(session, key));
            assertFalse(creds.replaceCodes(session, List.of(code)));
            assertEquals(1, creds.remaining(id));
            assertFalse(store.redeemRecovery(alice, spare, "stale"));
            var current = store.find("alice").orElseThrow();
            assertFalse(store.redeemRecovery(current, code, "replay"));
            store.issueReset("alice", token, Long.MAX_VALUE);
            assertTrue(store.redeemReset(current, token, "admin"));
            assertEquals(0, creds.remaining(id));
        } finally {
            cleanup();
        }
    }

    private void cleanup() throws Exception {
        if (url.startsWith("jdbc:h2:")) {
            return;
        }
        try (var connection = DriverManager.getConnection(url, user, password);
             var sql = connection.createStatement()) {
            for (String suffix : List.of("accounts", "invites", "password_resets", "join_grants", "schema",
                    "web_sessions", "protected_names", "remembered_logins", "retired_players", "audit_log", "invite_networks", "passkeys", "recovery_codes")) {
                sql.executeUpdate("DROP TABLE IF EXISTS " + prefix + suffix);
            }
        }
    }
}
