package dev.tkkr.crackauth.velocity.storage;

import dev.tkkr.crackauth.common.Usernames;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.UUID;

/** Check compatibility before changing tables, then apply resumable upgrades in version order. */
final class SqlSchema {
    static final int VERSION = 7;
    private final SqlDatabase db;

    SqlSchema(SqlDatabase db) {
        this.db = db;
    }

    static int version(Connection connection, String table) throws SQLException {
        try (Statement statement = connection.createStatement()) {
            statement.setQueryTimeout(3);
            try (ResultSet rows = statement.executeQuery("SELECT MAX(version) FROM `" + table + "`")) {
                return rows.next() ? rows.getInt(1) : 0;
            }
        }
    }

    void migrate(Connection connection) throws SQLException {
        int version = 0;
        try (ResultSet tables = connection.getMetaData().getTables(connection.getCatalog(), null, db.schema, null)) {
            while (tables.next()) {
                // JDBC treats underscores in a table pattern as wildcards.
                if (db.schema.equalsIgnoreCase(tables.getString("TABLE_NAME"))) {
                    version = version(connection, db.schema);
                    break;
                }
            }
        }
        if (version > VERSION) {
            throw new SQLException("The CrackAuth tables are from a newer version (schema " + version
                    + "); update the plugin");
        }
        try (Statement statement = connection.createStatement()) {
            statement.executeUpdate("CREATE TABLE IF NOT EXISTS `" + db.schema + "` (version INT NOT NULL)");
            statement.executeUpdate("CREATE TABLE IF NOT EXISTS " + db.accounts + " ("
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
                    + "CONSTRAINT " + db.accounts + "_key UNIQUE (username_key), "
                    + "CONSTRAINT " + db.accounts + "_player UNIQUE (player_id))");
            statement.executeUpdate("CREATE TABLE IF NOT EXISTS " + db.resets + " ("
                    + "account_id BIGINT PRIMARY KEY, token_hash CHAR(64) NOT NULL UNIQUE, expires_at BIGINT NOT NULL)");
            statement.executeUpdate("CREATE TABLE IF NOT EXISTS " + db.invites + " ("
                    + "id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY, "
                    + "token_hash CHAR(64) NOT NULL, "
                    + "max_uses INT NULL, "
                    + "uses INT NOT NULL DEFAULT 0, "
                    + "expires_at BIGINT NULL, "
                    + "revoked_at BIGINT NULL, "
                    + "created_by VARCHAR(64) NULL, "
                    + "created_at BIGINT NOT NULL, "
                    + "CONSTRAINT " + db.invites + "_token UNIQUE (token_hash))");
            statement.executeUpdate("CREATE TABLE IF NOT EXISTS " + db.grants + " ("
                    + "id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY, "
                    + "account_id BIGINT NOT NULL, "
                    + "address VARBINARY(16) NOT NULL, "
                    + "created_at BIGINT NOT NULL, "
                    + "expires_at BIGINT NOT NULL, "
                    + "used_at BIGINT NULL)");
            statement.executeUpdate("CREATE TABLE IF NOT EXISTS " + db.webSessions + " ("
                    + "id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY, "
                    + "token_hash CHAR(64) NOT NULL, "
                    + "account_id BIGINT NOT NULL, "
                    + "created_at BIGINT NOT NULL, "
                    + "last_seen_at BIGINT NOT NULL, "
                    + "expires_at BIGINT NOT NULL, "
                    + "persistent BOOLEAN NOT NULL, "
                    + "address VARCHAR(45) NULL, "
                    + "user_agent VARCHAR(255) NULL, "
                    + "CONSTRAINT " + db.webSessions + "_token UNIQUE (token_hash))");
            statement.executeUpdate("CREATE TABLE IF NOT EXISTS " + db.protectedNames + " ("
                    + "username_key VARCHAR(16) NOT NULL PRIMARY KEY, "
                    + "username VARCHAR(16) NOT NULL, "
                    + "premium_id CHAR(36) NOT NULL, "
                    + "first_seen_at BIGINT NOT NULL, "
                    + "last_seen_at BIGINT NOT NULL)");
            statement.executeUpdate("CREATE TABLE IF NOT EXISTS " + db.remembered + " ("
                    + "id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY, "
                    + "account_id BIGINT NOT NULL, "
                    + "address VARBINARY(16) NOT NULL, "
                    + "created_at BIGINT NOT NULL, "
                    + "expires_at BIGINT NOT NULL)");
        }
        if (!hasColumn(connection, db.accounts, "player_id")) {
            // Tables from schema 1: give every account the id it already plays under, its offline-mode UUID.
            try (Statement statement = connection.createStatement()) {
                statement.executeUpdate("ALTER TABLE " + db.accounts + " ADD COLUMN player_id CHAR(36) NULL");
            }
        }
        try (Statement statement = connection.createStatement()) {
            statement.executeUpdate("CREATE TABLE IF NOT EXISTS " + db.auditLog + " ("
                    + "id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY, created_at BIGINT NOT NULL, "
                    + "account_id BIGINT NULL, actor VARCHAR(64) NOT NULL, subject VARCHAR(64) NOT NULL, "
                    + "action_name VARCHAR(48) NOT NULL, result_code INT NOT NULL, address VARCHAR(45) NULL, "
                    + "INDEX audit_account (account_id, id), INDEX audit_time (created_at))");
            statement.executeUpdate("CREATE TABLE IF NOT EXISTS " + db.retired + " (player_id CHAR(36) PRIMARY KEY)");
            if (!hasColumn(connection, db.accounts, "auth_version")) {
                statement.executeUpdate("ALTER TABLE " + db.accounts + " ADD COLUMN auth_version BIGINT NOT NULL DEFAULT 0");
            }
        }
        try (Statement statement = connection.createStatement()) {
            statement.executeUpdate("CREATE TABLE IF NOT EXISTS " + db.passkeys + " ("
                    + "credential_id VARBINARY(1024) PRIMARY KEY, account_id BIGINT NOT NULL, "
                    + "user_handle VARBINARY(64) NOT NULL, public_key BLOB NOT NULL, sign_count BIGINT NOT NULL, "
                    + "label VARCHAR(64) NOT NULL, created_at BIGINT NOT NULL, last_used BIGINT NULL)");
            statement.executeUpdate("CREATE TABLE IF NOT EXISTS " + db.recovery + " ("
                    + "token_hash CHAR(64) PRIMARY KEY, account_id BIGINT NOT NULL)");
            statement.executeUpdate("CREATE TABLE IF NOT EXISTS " + db.inviteNetworks + " ("
                    + "invite_id BIGINT NOT NULL, network_hash CHAR(64) NOT NULL, uses INT NOT NULL, "
                    + "PRIMARY KEY (invite_id, network_hash))");
            if (!hasColumn(connection, db.accounts, "invite_id")) {
                statement.executeUpdate("ALTER TABLE " + db.accounts + " ADD COLUMN invite_id BIGINT NULL");
            }
            for (String column : List.of("restricted_name VARCHAR(16)", "description VARCHAR(128)", "network_limit INT")) {
                if (!hasColumn(connection, db.invites, column.split(" ")[0])) {
                    statement.executeUpdate("ALTER TABLE " + db.invites + " ADD COLUMN " + column + " NULL");
                }
            }
        }
        ensureIndex(connection, db.accounts, "invite_id");
        ensureIndex(connection, db.passkeys, "account_id");
        ensureIndex(connection, db.recovery, "account_id");
        // A previous migration may have stopped between adding the column and making it unique.
        if (!hasUniquePlayerId(connection)) {
            try (Statement statement = connection.createStatement()) {
                statement.executeUpdate("ALTER TABLE " + db.accounts + " ADD CONSTRAINT " + db.accounts
                        + "_player UNIQUE (player_id)");
            }
        }
        fillPlayerIds(connection);
        ensureIndex(connection, db.grants, "account_id, expires_at");
        ensureIndex(connection, db.webSessions, "account_id");
        ensureIndex(connection, db.remembered, "account_id, expires_at");
        if (version < VERSION) {
            try (PreparedStatement insert = connection.prepareStatement(
                    "INSERT INTO `" + db.schema + "` (version) VALUES (?)")) {
                insert.setInt(1, VERSION);
                insert.executeUpdate();
            }
        }
    }

    private boolean hasUniquePlayerId(Connection connection) throws SQLException {
        var columns = new HashMap<String, List<String>>();
        try (ResultSet indexes = connection.getMetaData().getIndexInfo(connection.getCatalog(), null, db.accounts, true, false)) {
            while (indexes.next()) {
                columns.computeIfAbsent(indexes.getString("INDEX_NAME"), ignored -> new ArrayList<>())
                        .add(indexes.getString("COLUMN_NAME"));
            }
        }
        return columns.values().stream().anyMatch(index -> index.size() == 1 && "player_id".equalsIgnoreCase(index.getFirst()));
    }

    private static void ensureIndex(Connection connection, String table, String columns) throws SQLException {
        String name = table + (columns.equals("invite_id") ? "_invite" : "_account");
        try (ResultSet indexes = connection.getMetaData().getIndexInfo(connection.getCatalog(), null, table, false, false)) {
            while (indexes.next()) {
                if (name.equalsIgnoreCase(indexes.getString("INDEX_NAME"))) {
                    return;
                }
            }
        }
        try (Statement statement = connection.createStatement()) {
            statement.executeUpdate("CREATE INDEX " + name + " ON " + table + " (" + columns + ")");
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
        record Missing(long id, String username) {}
        List<Missing> missing = new ArrayList<>();
        try (Statement statement = connection.createStatement();
             ResultSet rows = statement.executeQuery(
                     "SELECT id, username FROM " + db.accounts + " WHERE player_id IS NULL")) {
            while (rows.next()) {
                missing.add(new Missing(rows.getLong(1), rows.getString(2)));
            }
        }
        for (Missing row : missing) {
            UUID playerId = Usernames.offlineId(row.username());
            if (SqlAccountStore.playerIdTaken(db, connection, playerId)) {
                playerId = SqlAccountStore.randomPlayerId();
            }
            try (PreparedStatement update = connection.prepareStatement(
                    "UPDATE " + db.accounts + " SET player_id = ? WHERE id = ? AND player_id IS NULL")) {
                update.setString(1, playerId.toString());
                update.setLong(2, row.id());
                update.executeUpdate();
            }
        }
    }

}
