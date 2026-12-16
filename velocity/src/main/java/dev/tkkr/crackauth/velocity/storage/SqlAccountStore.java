package dev.tkkr.crackauth.velocity.storage;

import dev.tkkr.crackauth.common.Usernames;

import javax.sql.DataSource;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.SQLIntegrityConstraintViolationException;
import java.sql.Statement;
import java.sql.Types;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.function.BiPredicate;
import java.util.function.Predicate;

/** {@link AccountStore} on MariaDB or MySQL. The SQL also runs on H2 in MariaDB mode, which the tests use. */
public final class SqlAccountStore implements AccountStore {
    /** 2 added accounts.player_id; 3 added remembered logins; 4 reserves retired UUIDs and versions access. */
    private static final int SCHEMA_VERSION = 4;
    /** The most remembered logins one account keeps; the oldest go first. */
    private static final int REMEMBERED_PER_ACCOUNT = 20;
    private static final SecureRandom RANDOM = new SecureRandom();

    private final DataSource source;
    private final AutoCloseable closer;
    private final String accounts;
    private final String invites;
    private final String grants;
    private final String schema;
    private final String webSessions;
    private final String protectedNames;
    private final String remembered;
    private final String retired;

    public SqlAccountStore(DataSource source, AutoCloseable closer, String tablePrefix) {
        this.source = source;
        this.closer = closer;
        this.accounts = tablePrefix + "accounts";
        this.invites = tablePrefix + "invites";
        this.grants = tablePrefix + "join_grants";
        this.schema = tablePrefix + "schema";
        this.webSessions = tablePrefix + "web_sessions";
        this.protectedNames = tablePrefix + "protected_names";
        this.retired = tablePrefix + "retired_players";
        this.remembered = tablePrefix + "remembered_logins";
    }

    @Override
    public boolean healthy() throws StoreException {
        return run("check the CrackAuth schema", connection -> {
            try (Statement statement = connection.createStatement()) {
                statement.setQueryTimeout(3);
                try (ResultSet rows = statement.executeQuery("SELECT MAX(version) FROM " + schema)) {
                    return rows.next() && rows.getInt(1) == SCHEMA_VERSION;
                }
            }
        });
    }

    @Override
    public void migrate() throws StoreException {
        run("create the CrackAuth tables", connection -> {
            try (Statement statement = connection.createStatement()) {
                statement.executeUpdate("CREATE TABLE IF NOT EXISTS " + schema + " (version INT NOT NULL)");
                statement.executeUpdate("CREATE TABLE IF NOT EXISTS " + accounts + " ("
                        + "id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY, "
                        + "player_id CHAR(36) NULL, "
                        + "auth_version BIGINT NOT NULL DEFAULT 0, "
                        + "username VARCHAR(16) NOT NULL, "
                        + "username_key VARCHAR(16) NOT NULL, "
                        + "password_hash VARCHAR(255) NOT NULL, "
                        + "status VARCHAR(16) NOT NULL, "
                        + "created_at BIGINT NOT NULL, "
                        + "created_address VARCHAR(45) NULL, "
                        + "invite_id BIGINT NULL, "
                        + "last_login_at BIGINT NULL, "
                        + "last_login_address VARCHAR(45) NULL, "
                        + "CONSTRAINT " + accounts + "_key UNIQUE (username_key), "
                        + "CONSTRAINT " + accounts + "_player UNIQUE (player_id))");
                statement.executeUpdate("CREATE TABLE IF NOT EXISTS " + invites + " ("
                        + "id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY, "
                        + "token_hash CHAR(64) NOT NULL, "
                        + "max_uses INT NULL, "
                        + "uses INT NOT NULL DEFAULT 0, "
                        + "expires_at BIGINT NULL, "
                        + "revoked_at BIGINT NULL, "
                        + "created_by VARCHAR(64) NULL, "
                        + "created_at BIGINT NOT NULL, "
                        + "CONSTRAINT " + invites + "_token UNIQUE (token_hash))");
                statement.executeUpdate("CREATE TABLE IF NOT EXISTS " + grants + " ("
                        + "id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY, "
                        + "account_id BIGINT NOT NULL, "
                        + "address VARBINARY(16) NOT NULL, "
                        + "created_at BIGINT NOT NULL, "
                        + "expires_at BIGINT NOT NULL, "
                        + "used_at BIGINT NULL)");
                statement.executeUpdate("CREATE INDEX IF NOT EXISTS " + grants + "_account ON " + grants
                        + " (account_id, expires_at)");
                statement.executeUpdate("CREATE TABLE IF NOT EXISTS " + webSessions + " ("
                        + "id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY, "
                        + "token_hash CHAR(64) NOT NULL, "
                        + "account_id BIGINT NOT NULL, "
                        + "created_at BIGINT NOT NULL, "
                        + "last_seen_at BIGINT NOT NULL, "
                        + "expires_at BIGINT NOT NULL, "
                        + "persistent BOOLEAN NOT NULL, "
                        + "address VARCHAR(45) NULL, "
                        + "user_agent VARCHAR(255) NULL, "
                        + "CONSTRAINT " + webSessions + "_token UNIQUE (token_hash))");
                statement.executeUpdate("CREATE INDEX IF NOT EXISTS " + webSessions + "_account ON " + webSessions
                        + " (account_id)");
                statement.executeUpdate("CREATE TABLE IF NOT EXISTS " + protectedNames + " ("
                        + "username_key VARCHAR(16) NOT NULL PRIMARY KEY, "
                        + "username VARCHAR(16) NOT NULL, "
                        + "premium_id CHAR(36) NOT NULL, "
                        + "first_seen_at BIGINT NOT NULL, "
                        + "last_seen_at BIGINT NOT NULL)");
                statement.executeUpdate("CREATE TABLE IF NOT EXISTS " + remembered + " ("
                        + "id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY, "
                        + "account_id BIGINT NOT NULL, "
                        + "address VARBINARY(16) NOT NULL, "
                        + "created_at BIGINT NOT NULL, "
                        + "expires_at BIGINT NOT NULL)");
                statement.executeUpdate("CREATE INDEX IF NOT EXISTS " + remembered + "_account ON " + remembered
                        + " (account_id, expires_at)");
            }
            if (!hasColumn(connection, accounts, "player_id")) {
                // Tables from schema 1: give every account the id it already plays under, its offline-mode UUID.
                try (Statement statement = connection.createStatement()) {
                    statement.executeUpdate("ALTER TABLE " + accounts + " ADD COLUMN player_id CHAR(36) NULL");
                    statement.executeUpdate("ALTER TABLE " + accounts + " ADD CONSTRAINT " + accounts
                            + "_player UNIQUE (player_id)");
                }
            }
            try (Statement statement = connection.createStatement()) {
                statement.executeUpdate("CREATE TABLE IF NOT EXISTS " + retired + " (player_id CHAR(36) PRIMARY KEY)");
                if (!hasColumn(connection, accounts, "auth_version")) {
                    statement.executeUpdate("ALTER TABLE " + accounts + " ADD COLUMN auth_version BIGINT NOT NULL DEFAULT 0");
                }
            }
            fillPlayerIds(connection);
            try (Statement statement = connection.createStatement();
                 ResultSet rows = statement.executeQuery("SELECT MAX(version) FROM " + schema)) {
                int version = rows.next() ? rows.getInt(1) : 0;
                if (version > SCHEMA_VERSION) {
                    throw new SQLException("The CrackAuth tables are from a newer version (schema " + version
                            + "); update the plugin");
                }
                if (version < SCHEMA_VERSION) {
                    try (PreparedStatement insert = connection.prepareStatement(
                            "INSERT INTO " + schema + " (version) VALUES (?)")) {
                        insert.setInt(1, SCHEMA_VERSION);
                        insert.executeUpdate();
                    }
                }
            }
            return null;
        });
    }

    @Override
    public Optional<Account> find(String usernameKey) throws StoreException {
        return run("look up an account", connection -> {
            try (PreparedStatement statement = connection.prepareStatement(
                    "SELECT * FROM " + accounts + " WHERE username_key = ?")) {
                statement.setString(1, usernameKey);
                try (ResultSet rows = statement.executeQuery()) {
                    return rows.next() ? Optional.of(account(rows)) : Optional.empty();
                }
            }
        });
    }

    @Override
    public Optional<Account> findById(long id) throws StoreException {
        return run("look up an account", connection -> {
            try (PreparedStatement statement = connection.prepareStatement(
                    "SELECT * FROM " + accounts + " WHERE id = ?")) {
                statement.setLong(1, id);
                try (ResultSet rows = statement.executeQuery()) {
                    return rows.next() ? Optional.of(account(rows)) : Optional.empty();
                }
            }
        });
    }

    @Override
    public CreateResult create(String username, String passwordHash, String address, String inviteHash, long now)
            throws StoreException {
        return transaction("create an account", connection -> {
            long inviteId;
            try (PreparedStatement select = connection.prepareStatement("SELECT id FROM " + invites
                    + " WHERE token_hash = ? AND revoked_at IS NULL AND (max_uses IS NULL OR uses < max_uses)"
                    + " AND (expires_at IS NULL OR expires_at > ?)")) {
                select.setString(1, inviteHash);
                select.setLong(2, now);
                try (ResultSet rows = select.executeQuery()) {
                    if (!rows.next()) {
                        return CreateResult.INVITE_INVALID;
                    }
                    inviteId = rows.getLong(1);
                }
            }
            // The conditions are checked again here, so two sign-ups can never spend the last use twice.
            try (PreparedStatement spend = connection.prepareStatement("UPDATE " + invites
                    + " SET uses = uses + 1 WHERE id = ? AND revoked_at IS NULL AND (max_uses IS NULL OR uses < max_uses)"
                    + " AND (expires_at IS NULL OR expires_at > ?)")) {
                spend.setLong(1, inviteId);
                spend.setLong(2, now);
                if (spend.executeUpdate() != 1) {
                    return CreateResult.INVITE_INVALID;
                }
            }
            // A renamed account may still have the id this name maps to; then the new account gets a fresh one.
            UUID playerId = Usernames.offlineId(username);
            if (playerIdTaken(connection, playerId)) {
                playerId = randomPlayerId();
            }
            try (PreparedStatement insert = connection.prepareStatement("INSERT INTO " + accounts
                    + " (player_id, username, username_key, password_hash, status, created_at, created_address,"
                    + " invite_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")) {
                insert.setString(1, playerId.toString());
                insert.setString(2, username);
                insert.setString(3, Usernames.key(username));
                insert.setString(4, passwordHash);
                insert.setString(5, Account.Status.ACTIVE.name());
                insert.setLong(6, now);
                insert.setString(7, address);
                insert.setLong(8, inviteId);
                insert.executeUpdate();
            } catch (SQLIntegrityConstraintViolationException e) {
                return CreateResult.NAME_TAKEN;
            } catch (SQLException e) {
                // H2 and some driver versions report unique violations with SQLState 23xxx but a plain SQLException.
                if (e.getSQLState() != null && e.getSQLState().startsWith("23")) {
                    return CreateResult.NAME_TAKEN;
                }
                throw e;
            }
            return CreateResult.CREATED;
        }, result -> result == CreateResult.CREATED);
    }

    @Override
    public Optional<Invite> findInvite(String inviteHash) throws StoreException {
        return run("look up an invite", connection -> {
            try (PreparedStatement statement = connection.prepareStatement(
                    "SELECT * FROM " + invites + " WHERE token_hash = ?")) {
                statement.setString(1, inviteHash);
                try (ResultSet rows = statement.executeQuery()) {
                    return rows.next() ? Optional.of(invite(rows)) : Optional.empty();
                }
            }
        });
    }

    @Override
    public long createInvite(String inviteHash, Integer maxUses, Long expiresAt, String createdBy, long now)
            throws StoreException {
        return run("create an invite", connection -> {
            try (PreparedStatement statement = connection.prepareStatement("INSERT INTO " + invites
                    + " (token_hash, max_uses, uses, expires_at, created_by, created_at) VALUES (?, ?, 0, ?, ?, ?)",
                    Statement.RETURN_GENERATED_KEYS)) {
                statement.setString(1, inviteHash);
                if (maxUses == null) {
                    statement.setNull(2, Types.INTEGER);
                } else {
                    statement.setInt(2, maxUses);
                }
                if (expiresAt == null) {
                    statement.setNull(3, Types.BIGINT);
                } else {
                    statement.setLong(3, expiresAt);
                }
                statement.setString(4, createdBy);
                statement.setLong(5, now);
                statement.executeUpdate();
                try (ResultSet keys = statement.getGeneratedKeys()) {
                    if (!keys.next()) {
                        throw new SQLException("The database didn't return the new invite's id");
                    }
                    return keys.getLong(1);
                }
            }
        });
    }

    @Override
    public List<Invite> usableInvites(long now, int limit) throws StoreException {
        return run("list invites", connection -> {
            try (PreparedStatement statement = connection.prepareStatement("SELECT * FROM " + invites
                    + " WHERE revoked_at IS NULL AND (max_uses IS NULL OR uses < max_uses)"
                    + " AND (expires_at IS NULL OR expires_at > ?) ORDER BY id DESC LIMIT ?")) {
                statement.setLong(1, now);
                statement.setInt(2, limit);
                List<Invite> result = new ArrayList<>();
                try (ResultSet rows = statement.executeQuery()) {
                    while (rows.next()) {
                        result.add(invite(rows));
                    }
                }
                return result;
            }
        });
    }

    @Override
    public boolean revokeInvite(long id, long now) throws StoreException {
        return run("revoke an invite", connection -> {
            try (PreparedStatement statement = connection.prepareStatement("UPDATE " + invites
                    + " SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL AND (max_uses IS NULL OR uses < max_uses)"
                    + " AND (expires_at IS NULL OR expires_at > ?)")) {
                statement.setLong(1, now);
                statement.setLong(2, id);
                statement.setLong(3, now);
                return statement.executeUpdate() == 1;
            }
        });
    }

    @Override
    public boolean setStatus(String usernameKey, Account.Status status) throws StoreException {
        return transaction("change an account's status", connection -> {
            Account account = lockAccount(connection, usernameKey);
            if (account == null) {
                return false;
            }
            try (PreparedStatement statement = connection.prepareStatement(
                    "UPDATE " + accounts + " SET status = ? WHERE id = ?")) {
                statement.setString(1, status.name());
                statement.setLong(2, account.id());
                statement.executeUpdate();
            }
            if (status != Account.Status.ACTIVE || account.status() != Account.Status.ACTIVE) {
                revoke(connection, account.id(), null);
            }
            return true;
        }, changed -> changed);
    }

    private Account lockAccount(Connection connection, String key) throws SQLException {
        try (PreparedStatement query = connection.prepareStatement(
                "SELECT * FROM " + accounts + " WHERE username_key = ? FOR UPDATE")) {
            query.setString(1, key);
            try (ResultSet rows = query.executeQuery()) {
                return rows.next() ? account(rows) : null;
            }
        }
    }

    @Override
    public RenameResult rename(long accountId, String username) throws StoreException {
        return run("rename an account", connection -> {
            try (PreparedStatement statement = connection.prepareStatement(
                    "UPDATE " + accounts + " SET username = ?, username_key = ? WHERE id = ?")) {
                statement.setString(1, username);
                statement.setString(2, Usernames.key(username));
                statement.setLong(3, accountId);
                return statement.executeUpdate() == 1 ? RenameResult.RENAMED : RenameResult.NOT_FOUND;
            } catch (SQLException e) {
                if (e.getSQLState() != null && e.getSQLState().startsWith("23")) {
                    return RenameResult.NAME_TAKEN;
                }
                throw e;
            }
        });
    }

    @Override
    public Revoked changePassword(long id, String hash, Long version, Long keepSession) throws StoreException {
        return transaction("change a password", connection -> {
            try (PreparedStatement update = connection.prepareStatement("UPDATE " + accounts
                    + " SET password_hash = ? WHERE id = ?" + (version == null ? "" : " AND auth_version = ?"))) {
                update.setString(1, hash);
                update.setLong(2, id);
                if (version != null) {
                    update.setLong(3, version);
                }
                if (update.executeUpdate() != 1) {
                    return null;
                }
            }
            return revoke(connection, id, keepSession);
        }, changed -> changed != null);
    }

    @Override
    public boolean rehash(Account account, String hash) throws StoreException {
        return transaction("upgrade a password hash", connection -> {
            Account current = lockAccount(connection, Usernames.key(account.username()));
            if (current == null || current.id() != account.id() || current.status() != Account.Status.ACTIVE
                    || current.authVersion() != account.authVersion()
                    || !current.passwordHash().equals(account.passwordHash())) {
                return false;
            }
            try (PreparedStatement update = connection.prepareStatement(
                    "UPDATE " + accounts + " SET password_hash = ? WHERE id = ?")) {
                update.setString(1, hash);
                update.setLong(2, account.id());
                return update.executeUpdate() == 1;
            }
        }, changed -> changed);
    }

    @Override
    public Revoked revokeAccess(long id) throws StoreException {
        return transaction("revoke access", connection -> revoke(connection, id, null), ignored -> true);
    }

    private Revoked revoke(Connection connection, long id, Long keepSession) throws SQLException {
        try (PreparedStatement bump = connection.prepareStatement(
                "UPDATE " + accounts + " SET auth_version = auth_version + 1 WHERE id = ?")) {
            bump.setLong(1, id);
            bump.executeUpdate();
        }
        clear(connection, grants, id, null);
        int forgotten = clear(connection, remembered, id, null);
        return new Revoked(clear(connection, webSessions, id, keepSession), forgotten);
    }

    private int clear(Connection connection, String table, long id, Long keepSession) throws SQLException {
        try (PreparedStatement delete = connection.prepareStatement("DELETE FROM " + table
                + " WHERE account_id = ?" + (keepSession == null ? "" : " AND id <> ?"))) {
            delete.setLong(1, id);
            if (keepSession != null) {
                delete.setLong(2, keepSession);
            }
            return delete.executeUpdate();
        }
    }

    // Serialize issuance with revocation, including delayed writes from the proxy's worker pool.
    private void requireCurrent(Connection connection, long id, long version) throws SQLException {
        try (PreparedStatement query = connection.prepareStatement(
                "SELECT auth_version, status FROM " + accounts + " WHERE id = ? FOR UPDATE")) {
            query.setLong(1, id);
            try (ResultSet rows = query.executeQuery()) {
                if (!rows.next() || rows.getLong(1) != version || status(rows.getString(2)) != Account.Status.ACTIVE) {
                    throw new SQLException("Account access changed during authorization");
                }
            }
        }
    }

    @Override
    public boolean delete(String usernameKey) throws StoreException {
        return transaction("delete an account", connection -> {
            Account account = lockAccount(connection, usernameKey);
            if (account == null) {
                return false;
            }
            try (PreparedStatement reserve = connection.prepareStatement(
                    "INSERT INTO " + retired + " (player_id) VALUES (?)")) {
                reserve.setString(1, account.playerId().toString());
                reserve.executeUpdate();
            }
            revoke(connection, account.id(), null);
            try (PreparedStatement delete = connection.prepareStatement("DELETE FROM " + accounts + " WHERE id = ?")) {
                delete.setLong(1, account.id());
                return delete.executeUpdate() == 1;
            }
        }, deleted -> deleted);
    }

    @Override
    public void recordLogin(long accountId, String address, long now) throws StoreException {
        run("record a login", connection -> {
            try (PreparedStatement statement = connection.prepareStatement("UPDATE " + accounts
                    + " SET last_login_at = ?, last_login_address = ? WHERE id = ?")) {
                statement.setLong(1, now);
                statement.setString(2, address);
                statement.setLong(3, accountId);
                statement.executeUpdate();
            }
            return null;
        });
    }

    @Override
    public void createGrant(long accountId, long version, byte[] address, long expiresAt, long now) throws StoreException {
        transaction("authorize a join", connection -> {
            requireCurrent(connection, accountId, version);
            try (PreparedStatement cleanup = connection.prepareStatement("DELETE FROM " + grants
                    + " WHERE account_id = ? AND (expires_at <= ? OR used_at IS NOT NULL)")) {
                cleanup.setLong(1, accountId);
                cleanup.setLong(2, now);
                cleanup.executeUpdate();
            }
            try (PreparedStatement insert = connection.prepareStatement("INSERT INTO " + grants
                    + " (account_id, address, created_at, expires_at) VALUES (?, ?, ?, ?)")) {
                insert.setLong(1, accountId);
                insert.setBytes(2, address);
                insert.setLong(3, now);
                insert.setLong(4, expiresAt);
                insert.executeUpdate();
            }
            return null;
        }, ignored -> true);
    }

    @Override
    public boolean consumeGrant(long accountId, byte[] address, BiPredicate<byte[], byte[]> matches, long now)
            throws StoreException {
        return run("spend a join grant", connection -> {
            List<Long> candidates = new ArrayList<>();
            try (PreparedStatement select = connection.prepareStatement("SELECT id, address FROM " + grants
                    + " WHERE account_id = ? AND used_at IS NULL AND expires_at > ? ORDER BY id DESC LIMIT 20")) {
                select.setLong(1, accountId);
                select.setLong(2, now);
                try (ResultSet rows = select.executeQuery()) {
                    while (rows.next()) {
                        if (matches.test(rows.getBytes("address"), address)) {
                            candidates.add(rows.getLong("id"));
                        }
                    }
                }
            }
            for (long candidate : candidates) {
                try (PreparedStatement spend = connection.prepareStatement("UPDATE " + grants
                        + " SET used_at = ? WHERE id = ? AND used_at IS NULL AND expires_at > ?")) {
                    spend.setLong(1, now);
                    spend.setLong(2, candidate);
                    spend.setLong(3, now);
                    if (spend.executeUpdate() == 1) {
                        return true;
                    }
                }
            }
            return false;
        });
    }

    @Override
    public void rememberLogin(long accountId, long version, byte[] address, long expiresAt, long now) throws StoreException {
        transaction("remember a login", connection -> {
            requireCurrent(connection, accountId, version);
            List<Long> kept = new ArrayList<>();
            try (PreparedStatement select = connection.prepareStatement("SELECT id, address FROM " + remembered
                    + " WHERE account_id = ? AND expires_at > ? ORDER BY id DESC")) {
                select.setLong(1, accountId);
                select.setLong(2, now);
                try (ResultSet rows = select.executeQuery()) {
                    while (rows.next()) {
                        // The new row replaces one for the same address; the rest keep their own expiry.
                        if (!java.util.Arrays.equals(rows.getBytes("address"), address)
                                && kept.size() < REMEMBERED_PER_ACCOUNT - 1) {
                            kept.add(rows.getLong("id"));
                        }
                    }
                }
            }
            StringBuilder delete = new StringBuilder("DELETE FROM " + remembered + " WHERE account_id = ?");
            if (!kept.isEmpty()) {
                delete.append(" AND id NOT IN (").append("?, ".repeat(kept.size() - 1)).append("?)");
            }
            try (PreparedStatement cleanup = connection.prepareStatement(delete.toString())) {
                cleanup.setLong(1, accountId);
                for (int i = 0; i < kept.size(); i++) {
                    cleanup.setLong(i + 2, kept.get(i));
                }
                cleanup.executeUpdate();
            }
            try (PreparedStatement insert = connection.prepareStatement("INSERT INTO " + remembered
                    + " (account_id, address, created_at, expires_at) VALUES (?, ?, ?, ?)")) {
                insert.setLong(1, accountId);
                insert.setBytes(2, address);
                insert.setLong(3, now);
                insert.setLong(4, expiresAt);
                insert.executeUpdate();
            }
            return null;
        }, ignored -> true);
    }

    @Override
    public boolean loginRemembered(long accountId, byte[] address, BiPredicate<byte[], byte[]> matches, long now)
            throws StoreException {
        return run("check for a remembered login", connection -> {
            try (PreparedStatement select = connection.prepareStatement("SELECT address FROM " + remembered
                    + " WHERE account_id = ? AND expires_at > ?")) {
                select.setLong(1, accountId);
                select.setLong(2, now);
                try (ResultSet rows = select.executeQuery()) {
                    while (rows.next()) {
                        if (matches.test(rows.getBytes("address"), address)) {
                            return true;
                        }
                    }
                }
            }
            return false;
        });
    }

    @Override
    public int forgetLogins(long accountId) throws StoreException {
        return run("forget remembered logins", connection -> {
            try (PreparedStatement statement = connection.prepareStatement(
                    "DELETE FROM " + remembered + " WHERE account_id = ?")) {
                statement.setLong(1, accountId);
                return statement.executeUpdate();
            }
        });
    }

    @Override
    public long createWebSession(String tokenHash, long accountId, long version, long expiresAt, boolean persistent, String address,
                                 String userAgent, long now) throws StoreException {
        return transaction("sign a browser in", connection -> {
            requireCurrent(connection, accountId, version);
            try (PreparedStatement statement = connection.prepareStatement("INSERT INTO " + webSessions
                    + " (token_hash, account_id, created_at, last_seen_at, expires_at, persistent, address, user_agent)"
                    + " VALUES (?, ?, ?, ?, ?, ?, ?, ?)", Statement.RETURN_GENERATED_KEYS)) {
                statement.setString(1, tokenHash);
                statement.setLong(2, accountId);
                statement.setLong(3, now);
                statement.setLong(4, now);
                statement.setLong(5, expiresAt);
                statement.setBoolean(6, persistent);
                statement.setString(7, address);
                statement.setString(8, userAgent == null ? null
                        : userAgent.substring(0, Math.min(255, userAgent.length())));
                statement.executeUpdate();
                try (ResultSet keys = statement.getGeneratedKeys()) {
                    if (!keys.next()) {
                        throw new SQLException("The database didn't return the new session's id");
                    }
                    return keys.getLong(1);
                }
            }
        }, ignored -> true);
    }

    @Override
    public Optional<WebSession> findWebSession(String tokenHash, long now) throws StoreException {
        return run("look up a browser session", connection -> {
            try (PreparedStatement statement = connection.prepareStatement("SELECT s.id AS session_id, "
                    + "s.created_at AS session_created_at, s.last_seen_at, s.expires_at, s.persistent, a.* FROM "
                    + webSessions + " s JOIN " + accounts + " a ON a.id = s.account_id"
                    + " WHERE s.token_hash = ? AND s.expires_at > ?")) {
                statement.setString(1, tokenHash);
                statement.setLong(2, now);
                try (ResultSet rows = statement.executeQuery()) {
                    if (!rows.next()) {
                        return Optional.empty();
                    }
                    return Optional.of(new WebSession(rows.getLong("session_id"), account(rows),
                            rows.getLong("session_created_at"), rows.getLong("last_seen_at"),
                            rows.getLong("expires_at"), rows.getBoolean("persistent")));
                }
            }
        });
    }

    @Override
    public void touchWebSession(long id, long expiresAt, long now) throws StoreException {
        run("refresh a browser session", connection -> {
            try (PreparedStatement statement = connection.prepareStatement("UPDATE " + webSessions
                    + " SET last_seen_at = ?, expires_at = ? WHERE id = ?")) {
                statement.setLong(1, now);
                statement.setLong(2, expiresAt);
                statement.setLong(3, id);
                statement.executeUpdate();
            }
            return null;
        });
    }

    @Override
    public void endWebSession(long id) throws StoreException {
        run("sign a browser out", connection -> {
            try (PreparedStatement statement = connection.prepareStatement(
                    "DELETE FROM " + webSessions + " WHERE id = ?")) {
                statement.setLong(1, id);
                statement.executeUpdate();
            }
            return null;
        });
    }

    @Override
    public int endWebSessions(long accountId, Long exceptId) throws StoreException {
        return run("sign browsers out", connection -> {
            try (PreparedStatement statement = connection.prepareStatement("DELETE FROM " + webSessions
                    + " WHERE account_id = ? AND id <> ?")) {
                statement.setLong(1, accountId);
                statement.setLong(2, exceptId == null ? -1 : exceptId);
                return statement.executeUpdate();
            }
        });
    }

    @Override
    public int countWebSessions(long accountId, long now) throws StoreException {
        return run("count browser sessions", connection -> {
            try (PreparedStatement statement = connection.prepareStatement("SELECT COUNT(*) FROM " + webSessions
                    + " WHERE account_id = ? AND expires_at > ?")) {
                statement.setLong(1, accountId);
                statement.setLong(2, now);
                try (ResultSet rows = statement.executeQuery()) {
                    return rows.next() ? rows.getInt(1) : 0;
                }
            }
        });
    }

    @Override
    public void protectName(String username, java.util.UUID premiumId, long now) throws StoreException {
        run("protect a premium name", connection -> {
            try (PreparedStatement update = connection.prepareStatement("UPDATE " + protectedNames
                    + " SET username = ?, premium_id = ?, last_seen_at = ? WHERE username_key = ?")) {
                update.setString(1, username);
                update.setString(2, premiumId.toString());
                update.setLong(3, now);
                update.setString(4, Usernames.key(username));
                if (update.executeUpdate() == 1) {
                    return null;
                }
            }
            try (PreparedStatement insert = connection.prepareStatement("INSERT INTO " + protectedNames
                    + " (username_key, username, premium_id, first_seen_at, last_seen_at) VALUES (?, ?, ?, ?, ?)")) {
                insert.setString(1, Usernames.key(username));
                insert.setString(2, username);
                insert.setString(3, premiumId.toString());
                insert.setLong(4, now);
                insert.setLong(5, now);
                insert.executeUpdate();
            } catch (SQLException e) {
                // Two logins at once both inserted; the other one already protected the name.
                if (e.getSQLState() == null || !e.getSQLState().startsWith("23")) {
                    throw e;
                }
            }
            return null;
        });
    }

    @Override
    public boolean nameProtected(String usernameKey) throws StoreException {
        return run("check a protected name", connection -> {
            try (PreparedStatement statement = connection.prepareStatement(
                    "SELECT 1 FROM " + protectedNames + " WHERE username_key = ?")) {
                statement.setString(1, usernameKey);
                try (ResultSet rows = statement.executeQuery()) {
                    return rows.next();
                }
            }
        });
    }

    @Override
    public boolean unprotectName(String usernameKey) throws StoreException {
        return run("unprotect a name", connection -> {
            try (PreparedStatement statement = connection.prepareStatement(
                    "DELETE FROM " + protectedNames + " WHERE username_key = ?")) {
                statement.setString(1, usernameKey);
                return statement.executeUpdate() == 1;
            }
        });
    }

    @Override
    public void purge(long now) throws StoreException {
        run("remove expired grants and sessions", connection -> {
            try (PreparedStatement statement = connection.prepareStatement(
                    "DELETE FROM " + grants + " WHERE expires_at <= ? OR used_at IS NOT NULL")) {
                statement.setLong(1, now);
                statement.executeUpdate();
            }
            try (PreparedStatement statement = connection.prepareStatement(
                    "DELETE FROM " + webSessions + " WHERE expires_at <= ?")) {
                statement.setLong(1, now);
                statement.executeUpdate();
            }
            try (PreparedStatement statement = connection.prepareStatement(
                    "DELETE FROM " + remembered + " WHERE expires_at <= ?")) {
                statement.setLong(1, now);
                statement.executeUpdate();
            }
            return null;
        });
    }

    @Override
    public void close() {
        try {
            closer.close();
        } catch (Exception ignored) {
            // Closing the pool on shutdown; nothing else to do.
        }
    }

    private static boolean hasColumn(Connection connection, String table, String column) throws SQLException {
        try (Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery("SELECT * FROM " + table + " WHERE 1 = 0")) {
            var metadata = rows.getMetaData();
            for (int index = 1; index <= metadata.getColumnCount(); index++) {
                if (column.equalsIgnoreCase(metadata.getColumnName(index))) {
                    return true;
                }
            }
            return false;
        }
    }

    /** Gives accounts without a player id the offline-mode UUID of their name, or a fresh one if that is taken. */
    private void fillPlayerIds(Connection connection) throws SQLException {
        List<Object[]> missing = new ArrayList<>();
        try (Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery(
                     "SELECT id, username FROM " + accounts + " WHERE player_id IS NULL")) {
            while (rows.next()) {
                missing.add(new Object[] {rows.getLong(1), rows.getString(2)});
            }
        }
        for (Object[] row : missing) {
            UUID playerId = Usernames.offlineId((String) row[1]);
            if (playerIdTaken(connection, playerId)) {
                playerId = randomPlayerId();
            }
            try (PreparedStatement update = connection.prepareStatement(
                    "UPDATE " + accounts + " SET player_id = ? WHERE id = ? AND player_id IS NULL")) {
                update.setString(1, playerId.toString());
                update.setLong(2, (Long) row[0]);
                update.executeUpdate();
            }
        }
    }

    private boolean playerIdTaken(Connection connection, UUID playerId) throws SQLException {
        try (PreparedStatement select = connection.prepareStatement(
                "SELECT 1 FROM " + accounts + " WHERE player_id = ? UNION ALL SELECT 1 FROM " + retired
                        + " WHERE player_id = ?")) {
            select.setString(1, playerId.toString());
            select.setString(2, playerId.toString());
            try (ResultSet rows = select.executeQuery()) {
                return rows.next();
            }
        }
    }

    /**
     * A fresh offline-mode identity: a version 3 UUID like every offline player's, so the proxy and the backend
     * treat it as one, but of random bytes rather than a name.
     */
    static UUID randomPlayerId() {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        return UUID.nameUUIDFromBytes(bytes);
    }

    private static Account account(ResultSet rows) throws SQLException {
        String playerId = rows.getString("player_id");
        return new Account(
                rows.getLong("id"),
                playerId == null ? Usernames.offlineId(rows.getString("username")) : UUID.fromString(playerId),
                rows.getString("username"),
                rows.getString("password_hash"),
                status(rows.getString("status")),
                rows.getLong("created_at"),
                rows.getString("created_address"),
                nullableLong(rows, "invite_id"),
                nullableLong(rows, "last_login_at"),
                rows.getString("last_login_address"), rows.getLong("auth_version"));
    }

    private static Invite invite(ResultSet rows) throws SQLException {
        int maxUses = rows.getInt("max_uses");
        Integer max = rows.wasNull() ? null : maxUses;
        return new Invite(rows.getLong("id"), max, rows.getInt("uses"), nullableLong(rows, "expires_at"),
                nullableLong(rows, "revoked_at"), rows.getString("created_by"), rows.getLong("created_at"));
    }

    private static Account.Status status(String value) {
        try {
            return Account.Status.valueOf(value);
        } catch (IllegalArgumentException | NullPointerException e) {
            // An unknown status written by another tool must never grant access.
            return Account.Status.DISABLED;
        }
    }

    private static Long nullableLong(ResultSet rows, String column) throws SQLException {
        long value = rows.getLong(column);
        return rows.wasNull() ? null : value;
    }

    @FunctionalInterface
    private interface Work<T> {
        T apply(Connection connection) throws SQLException;
    }

    private <T> T run(String action, Work<T> work) throws StoreException {
        try (Connection connection = source.getConnection()) {
            return work.apply(connection);
        } catch (SQLException e) {
            throw new StoreException("Could not " + action + ": " + e.getMessage(), e);
        }
    }

    /** Runs {@code work} in a transaction, committing when {@code commit} accepts its result and rolling back else. */
    private <T> T transaction(String action, Work<T> work, Predicate<T> commit)
            throws StoreException {
        try (Connection connection = source.getConnection()) {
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
        } catch (SQLException e) {
            throw new StoreException("Could not " + action + ": " + e.getMessage(), e);
        }
    }
}
