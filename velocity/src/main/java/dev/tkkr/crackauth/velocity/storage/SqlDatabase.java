package dev.tkkr.crackauth.velocity.storage;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.function.Predicate;

/** One readiness gate for every SQL operation, regardless of its caller. */
final class SqlDatabase implements AutoCloseable {
    private volatile boolean migrated;
    private final DataSource source;
    private final AutoCloseable closer;
    final String accounts;
    final String invites;
    final String resets;
    final String passkeys;
    final String recovery;
    final String inviteNetworks;
    final String grants;
    final String schema;
    final String webSessions;
    final String protectedNames;
    final String remembered;
    final String retired;
    final String auditLog;

    SqlDatabase(DataSource source, AutoCloseable closer, String tablePrefix) {
        this.source = source;
        this.closer = closer;
        this.accounts = tablePrefix + "accounts";
        passkeys = tablePrefix + "passkeys";
        recovery = tablePrefix + "recovery_codes";
        inviteNetworks = tablePrefix + "invite_networks";
        this.resets = tablePrefix + "password_resets";
        this.invites = tablePrefix + "invites";
        this.grants = tablePrefix + "join_grants";
        this.schema = tablePrefix + "schema";
        this.webSessions = tablePrefix + "web_sessions";
        this.protectedNames = tablePrefix + "protected_names";
        this.auditLog = tablePrefix + "audit_log";
        this.retired = tablePrefix + "retired_players";
        this.remembered = tablePrefix + "remembered_logins";
    }

    synchronized void migrate() throws StoreException {
        migrated = false;
        inspect("migrate the CrackAuth schema", connection -> {
            new SqlSchema(this).migrate(connection);
            return null;
        });
        migrated = true;
    }

    boolean migrated() {
        return migrated;
    }

    /** Lock the browser after the account, then check expiry after any wait for the lock. */
    boolean lockBrowser(Connection connection, long accountId, long sessionId) throws SQLException {
        try (var lock = connection.prepareStatement("SELECT expires_at FROM " + webSessions
                + " WHERE id = ? AND account_id = ? FOR UPDATE")) {
            lock.setLong(1, sessionId);
            lock.setLong(2, accountId);
            try (var rows = lock.executeQuery()) {
                return rows.next() && rows.getLong(1) > System.currentTimeMillis();
            }
        }
    }

    java.util.Optional<AccountStore.Pool> pool() {
        if (source instanceof com.zaxxer.hikari.HikariDataSource hikari && hikari.getHikariPoolMXBean() != null) {
            var pool = hikari.getHikariPoolMXBean();
            return java.util.Optional.of(new AccountStore.Pool(pool.getActiveConnections(), pool.getIdleConnections(),
                    pool.getThreadsAwaitingConnection(), hikari.getMaximumPoolSize()));
        }
        return java.util.Optional.empty();
    }

    boolean healthy() throws StoreException {
        return migrated && inspect("check the CrackAuth schema", connection ->
                SqlSchema.version(connection, schema) == SqlSchema.VERSION);
    }

    @Override
    public void close() {
        try {
            closer.close();
        } catch (Exception ignored) {
            // Closing the pool on shutdown; nothing else to do.
        }
    }

    @FunctionalInterface
    interface Work<T> {
        T apply(Connection connection) throws SQLException;
    }

    <T> T run(String action, Work<T> work) throws StoreException {
        if (!migrated) {
            throw new StoreException("CrackAuth database migration has not completed", null);
        }
        return inspect(action, work);
    }

    private <T> T inspect(String action, Work<T> work) throws StoreException {
        try (Connection connection = source.getConnection()) {
            return work.apply(connection);
        } catch (SQLException e) {
            throw new StoreException("Could not " + action + ": " + e.getMessage(), e);
        }
    }

    /** Runs {@code work} in a transaction, committing when {@code commit} accepts its result and rolling back else. */
    <T> T transaction(String action, Work<T> work, Predicate<T> commit)
            throws StoreException {
        return run(action, connection -> {
            boolean autoCommit = connection.getAutoCommit();
            connection.setAutoCommit(false);
            try {
                T result = work.apply(connection);
                if (commit.test(result)) {
                    connection.commit();
                } else {
                    connection.rollback();
                }
                return result;
            } catch (SQLException | RuntimeException e) {
                connection.rollback();
                throw e;
            } finally {
                connection.setAutoCommit(autoCommit);
            }
        });
    }
}
