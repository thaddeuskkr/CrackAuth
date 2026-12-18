package dev.tkkr.crackauth.velocity.storage;

import dev.tkkr.crackauth.velocity.security.AddressPrefix;
import dev.tkkr.crackauth.velocity.storage.AccountStore.Access;
import dev.tkkr.crackauth.velocity.storage.AccountStore.AccessKind;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Optional;
import java.util.function.BiPredicate;

/** Browser sessions, one-use grants and remembered networks share the account row lock. */
final class SqlAccess {
    /** The most remembered logins one account keeps; the oldest go first. */
    private static final int REMEMBERED_PER_ACCOUNT = 20;
    private final SqlDatabase db;

    SqlAccess(SqlDatabase db) {
        this.db = db;
    }

    // Serialize issuance with revocation, including delayed writes from the proxy's worker pool.
    private void requireCurrent(Connection connection, long id, long version) throws SQLException {
        try (PreparedStatement query = connection.prepareStatement(
                "SELECT auth_version, status FROM " + db.accounts + " WHERE id = ? FOR UPDATE")) {
            query.setLong(1, id);
            try (ResultSet rows = query.executeQuery()) {
                if (!rows.next() || rows.getLong(1) != version || SqlAccountStore.status(rows.getString(2)) != Account.Status.ACTIVE) {
                    throw new SQLException("Account access changed during authorization");
                }
            }
        }
    }

    private String accessTable(AccessKind kind) {
        return switch (kind) {
            case BROWSER -> db.webSessions;
            case NETWORK -> db.remembered;
            case GRANT -> db.grants;
        };
    }

    private String active(AccessKind kind) {
        return " WHERE account_id = ? AND expires_at > ?" + (kind == AccessKind.GRANT ? " AND used_at IS NULL" : "");
    }

    List<Access> access(long accountId, AddressPrefix prefix, long now) throws StoreException {
        return db.run("list active sessions", connection -> {
            List<Access> result = new ArrayList<>();
            // Older rows or a wider configured prefix can give one network several active addresses.
            var networks = new LinkedHashMap<String, Access>();
            for (AccessKind kind : AccessKind.values()) {
                boolean browser = kind == AccessKind.BROWSER;
                String extra = browser ? ", last_seen_at, user_agent, persistent" : "";
                try (PreparedStatement query = connection.prepareStatement("SELECT id, address, created_at, expires_at"
                        + extra + " FROM " + accessTable(kind) + active(kind) + " ORDER BY id DESC")) {
                    query.setLong(1, accountId);
                    query.setLong(2, now);
                    try (ResultSet rows = query.executeQuery()) {
                        while (rows.next()) {
                            String address = browser ? rows.getString("address")
                                    : prefix.key(rows.getBytes("address"));
                            Access entry = new Access(kind, rows.getLong("id"), address, rows.getLong("created_at"),
                                    browser ? rows.getLong("last_seen_at") : 0, rows.getLong("expires_at"),
                                    browser ? rows.getString("user_agent") : null, browser && rows.getBoolean("persistent"));
                            if (kind == AccessKind.NETWORK) {
                                networks.merge(address, entry, (left, right) -> left.expires() >= right.expires() ? left : right);
                            } else {
                                result.add(entry);
                            }
                        }
                    }
                }
            }
            result.addAll(networks.values());
            return result;
        });
    }

    private boolean forgetNetwork(long accountId, long id, AddressPrefix prefix, long now) throws StoreException {
        return db.transaction("forget a remembered network", connection -> {
            // Serialize with rememberLogin. Never use a stale or foreign entry to identify a network.
            try (PreparedStatement lock = connection.prepareStatement(
                    "SELECT id FROM " + db.accounts + " WHERE id = ? FOR UPDATE")) {
                lock.setLong(1, accountId);
                try (ResultSet rows = lock.executeQuery()) {
                    if (!rows.next()) {
                        return false;
                    }
                }
            }
            var addresses = new HashMap<Long, byte[]>();
            try (PreparedStatement select = connection.prepareStatement(
                    "SELECT id, address FROM " + db.remembered + active(AccessKind.NETWORK) + " FOR UPDATE")) {
                select.setLong(1, accountId);
                select.setLong(2, now);
                try (ResultSet rows = select.executeQuery()) {
                    while (rows.next()) {
                        addresses.put(rows.getLong(1), rows.getBytes(2));
                    }
                }
            }
            byte[] target = addresses.get(id);
            if (target == null) {
                return false;
            }
            try (PreparedStatement delete = connection.prepareStatement(
                    "DELETE FROM " + db.remembered + active(AccessKind.NETWORK) + " AND id = ?")) {
                delete.setLong(1, accountId);
                delete.setLong(2, now);
                for (var entry : addresses.entrySet()) {
                    if (prefix.matches(target, entry.getValue())) {
                        delete.setLong(3, entry.getKey());
                        delete.addBatch();
                    }
                }
                delete.executeBatch();
            }
            return true;
        }, removed -> removed);
    }

    boolean revokeOne(long accountId, AccessKind kind, long id, AddressPrefix prefix, long now)
            throws StoreException {
        if (kind == AccessKind.NETWORK) {
            return forgetNetwork(accountId, id, prefix, now);
        }
        return db.run("revoke a session", connection -> {
            try (PreparedStatement delete = connection.prepareStatement(
                    "DELETE FROM " + accessTable(kind) + active(kind) + " AND id = ?")) {
                delete.setLong(1, accountId);
                delete.setLong(2, now);
                delete.setLong(3, id);
                return delete.executeUpdate() == 1;
            }
        });
    }

    void createGrant(long accountId, long version, byte[] address, long expiresAt, long now) throws StoreException {
        db.transaction("authorize a join", connection -> {
            requireCurrent(connection, accountId, version);
            try (PreparedStatement cleanup = connection.prepareStatement("DELETE FROM " + db.grants
                    + " WHERE account_id = ? AND (expires_at <= ? OR used_at IS NOT NULL)")) {
                cleanup.setLong(1, accountId);
                cleanup.setLong(2, now);
                cleanup.executeUpdate();
            }
            try (PreparedStatement insert = connection.prepareStatement("INSERT INTO " + db.grants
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

    boolean consumeGrant(long accountId, byte[] address, BiPredicate<byte[], byte[]> matches, long now)
            throws StoreException {
        return db.run("spend a join grant", connection -> {
            // Bound the result set without imposing a limit on how many networks may hold a pass.
            final int pageSize = 64;
            try (PreparedStatement select = connection.prepareStatement("SELECT id, address FROM " + db.grants
                    + active(AccessKind.GRANT) + " AND id < ? ORDER BY id DESC LIMIT " + pageSize);
                 PreparedStatement spend = connection.prepareStatement("UPDATE " + db.grants
                         + " SET used_at = ? WHERE id = ? AND used_at IS NULL AND expires_at > ?")) {
                select.setLong(1, accountId);
                select.setLong(2, now);
                spend.setLong(1, now);
                spend.setLong(3, now);
                long before = Long.MAX_VALUE;
                int count;
                do {
                    select.setLong(3, before);
                    count = 0;
                    try (ResultSet rows = select.executeQuery()) {
                        while (rows.next()) {
                            count++;
                            before = rows.getLong("id");
                            if (matches.test(rows.getBytes("address"), address)) {
                                spend.setLong(2, before);
                                if (spend.executeUpdate() == 1) {
                                    return true;
                                }
                            }
                        }
                    }
                } while (count == pageSize);
                return false;
            }
        });
    }

    void rememberLogin(long accountId, long version, byte[] address, AddressPrefix prefix,
                       long expiresAt, long now) throws StoreException {
        db.transaction("remember a login", connection -> {
            requireCurrent(connection, accountId, version);
            List<Long> kept = new ArrayList<>();
            try (PreparedStatement select = connection.prepareStatement("SELECT id, address FROM " + db.remembered
                    + " WHERE account_id = ? AND expires_at > ? ORDER BY id DESC")) {
                select.setLong(1, accountId);
                select.setLong(2, now);
                try (ResultSet rows = select.executeQuery()) {
                    while (rows.next()) {
                        // The new row replaces one for the same network; the rest keep their own expiry.
                        if (!prefix.matches(rows.getBytes("address"), address)
                                && kept.size() < REMEMBERED_PER_ACCOUNT - 1) {
                            kept.add(rows.getLong("id"));
                        }
                    }
                }
            }
            StringBuilder delete = new StringBuilder("DELETE FROM " + db.remembered + " WHERE account_id = ?");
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
            try (PreparedStatement insert = connection.prepareStatement("INSERT INTO " + db.remembered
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

    boolean loginRemembered(long accountId, byte[] address, BiPredicate<byte[], byte[]> matches, long now)
            throws StoreException {
        return db.run("check for a remembered login", connection -> {
            try (PreparedStatement select = connection.prepareStatement("SELECT address FROM " + db.remembered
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

    long createWebSession(String tokenHash, long accountId, long version, long expiresAt, boolean persistent, String address,
                          String userAgent, long now, Credentials.Use use) throws StoreException {
        return db.transaction("sign a browser in", connection -> {
            requireCurrent(connection, accountId, version);
            // A removed key or a concurrent newer assertion must not issue a cookie.
            if (use != null) {
                try (var update = connection.prepareStatement("UPDATE " + db.passkeys
                        + " SET sign_count = ?, last_used = ? WHERE account_id = ? AND credential_id = ?"
                        + " AND sign_count = ? AND public_key = ? AND user_handle = ?")) {
                    update.setLong(1, use.counter());
                    update.setLong(2, now);
                    update.setLong(3, accountId);
                    update.setBytes(4, use.key().id());
                    update.setLong(5, use.key().counter());
                    update.setBytes(6, use.key().cose());
                    update.setBytes(7, use.key().handle());
                    if (update.executeUpdate() != 1) return 0L;
                }
            }
            try (PreparedStatement statement = connection.prepareStatement("INSERT INTO " + db.webSessions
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

    Optional<WebSession> findWebSession(String tokenHash, long now) throws StoreException {
        return db.run("look up a browser session", connection -> {
            try (PreparedStatement statement = connection.prepareStatement("SELECT s.id AS session_id, "
                    + "s.created_at AS session_created_at, s.last_seen_at, s.expires_at, s.persistent, a.* FROM "
                    + db.webSessions + " s JOIN " + db.accounts + " a ON a.id = s.account_id"
                    + " WHERE s.token_hash = ? AND s.expires_at > ?")) {
                statement.setString(1, tokenHash);
                statement.setLong(2, now);
                try (ResultSet rows = statement.executeQuery()) {
                    if (!rows.next()) {
                        return Optional.empty();
                    }
                    return Optional.of(new WebSession(rows.getLong("session_id"), SqlAccountStore.account(rows),
                            rows.getLong("session_created_at"), rows.getLong("last_seen_at"),
                            rows.getLong("expires_at"), rows.getBoolean("persistent")));
                }
            }
        });
    }

    void touchWebSession(long id, long expiresAt, long now) throws StoreException {
        db.run("refresh a browser session", connection -> {
            try (PreparedStatement statement = connection.prepareStatement("UPDATE " + db.webSessions
                    + " SET last_seen_at = ?, expires_at = ? WHERE id = ?")) {
                statement.setLong(1, now);
                statement.setLong(2, expiresAt);
                statement.setLong(3, id);
                statement.executeUpdate();
            }
            return null;
        });
    }

    void endWebSession(long id) throws StoreException {
        db.run("sign a browser out", connection -> {
            try (PreparedStatement statement = connection.prepareStatement(
                    "DELETE FROM " + db.webSessions + " WHERE id = ?")) {
                statement.setLong(1, id);
                statement.executeUpdate();
            }
            return null;
        });
    }

    int countWebSessions(long accountId, long now) throws StoreException {
        return db.run("count browser sessions", connection -> {
            try (PreparedStatement statement = connection.prepareStatement("SELECT COUNT(*) FROM " + db.webSessions
                    + " WHERE account_id = ? AND expires_at > ?")) {
                statement.setLong(1, accountId);
                statement.setLong(2, now);
                try (ResultSet rows = statement.executeQuery()) {
                    return rows.next() ? rows.getInt(1) : 0;
                }
            }
        });
    }
}
