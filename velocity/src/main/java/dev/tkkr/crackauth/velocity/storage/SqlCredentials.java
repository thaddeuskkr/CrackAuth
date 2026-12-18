package dev.tkkr.crackauth.velocity.storage;

import java.sql.Connection;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

final class SqlCredentials implements Credentials {
    private final SqlDatabase db;

    SqlCredentials(SqlDatabase db) {
        this.db = db;
    }

    private List<Key> read(Connection connection, long owner, byte[] id) throws SQLException {
        try (var query = connection.prepareStatement("SELECT * FROM " + db.passkeys
                + (id == null ? " WHERE account_id = ? ORDER BY created_at" : " WHERE credential_id = ?"))) {
            if (id == null) query.setLong(1, owner);
            else query.setBytes(1, id);
            var keys = new ArrayList<Key>();
            try (var rows = query.executeQuery()) {
                while (rows.next()) {
                    keys.add(new Key(rows.getLong("account_id"), rows.getBytes("credential_id"),
                            rows.getBytes("user_handle"), rows.getBytes("public_key"), rows.getLong("sign_count"),
                            rows.getString("label"), rows.getLong("created_at"), rows.getObject("last_used", Long.class)));
                }
            }
            return keys;
        }
    }

    public List<Key> keys(long accountId) throws StoreException {
        return db.run("list passkeys", connection -> read(connection, accountId, null));
    }

    public Optional<Key> find(byte[] id) throws StoreException {
        return db.run("find a passkey", connection -> read(connection, 0, id).stream().findFirst());
    }

    // Recheck both the account version and the specific browser after password verification.
    private boolean edit(WebSession session, SqlDatabase.Work<Boolean> work) throws StoreException {
        Account account = session.account();
        return db.transaction("update account credentials", connection -> {
            try (var lock = connection.prepareStatement("SELECT status, auth_version FROM " + db.accounts
                    + " WHERE id = ? FOR UPDATE")) {
                lock.setLong(1, account.id());
                try (var rows = lock.executeQuery()) {
                    if (!rows.next() || !"ACTIVE".equals(rows.getString(1))
                            || account.authVersion() != rows.getLong(2)) return false;
                }
            }
            try (var lock = connection.prepareStatement("SELECT expires_at FROM " + db.webSessions
                    + " WHERE id = ? AND account_id = ? FOR UPDATE")) {
                lock.setLong(1, session.id());
                lock.setLong(2, account.id());
                try (var rows = lock.executeQuery()) {
                    if (!rows.next() || rows.getLong(1) <= System.currentTimeMillis()) return false;
                }
            }
            return work.apply(connection);
        }, changed -> changed);
    }

    public boolean add(WebSession session, Key key) throws StoreException {
        return edit(session, connection -> {
            if (key.accountId() != session.account().id() || key.id().length > 1024) return false;
            List<Key> existing = read(connection, key.accountId(), null);
            if (existing.size() >= 10 || existing.stream().anyMatch(k -> !java.util.Arrays.equals(k.handle(), key.handle()))) {
                return false;
            }
            try (var insert = connection.prepareStatement("INSERT INTO " + db.passkeys
                    + " (credential_id, account_id, user_handle, public_key, sign_count, label, created_at)"
                    + " VALUES (?, ?, ?, ?, ?, ?, ?)")) {
                insert.setBytes(1, key.id());
                insert.setLong(2, key.accountId());
                insert.setBytes(3, key.handle());
                insert.setBytes(4, key.cose());
                insert.setLong(5, key.counter());
                insert.setString(6, key.label());
                insert.setLong(7, key.created());
                return insert.executeUpdate() == 1;
            } catch (SQLException e) {
                if ("23000".equals(e.getSQLState()) || "23505".equals(e.getSQLState())) return false;
                throw e;
            }
        });
    }

    public boolean remove(WebSession session, byte[] id) throws StoreException {
        return edit(session, connection -> {
            try (var delete = connection.prepareStatement("DELETE FROM " + db.passkeys
                    + " WHERE credential_id = ? AND account_id = ?")) {
                delete.setBytes(1, id);
                delete.setLong(2, session.account().id());
                return delete.executeUpdate() == 1;
            }
        });
    }

    public boolean replaceCodes(WebSession session, List<String> hashes) throws StoreException {
        return edit(session, connection -> {
            long id = session.account().id();
            try (var delete = connection.prepareStatement("DELETE FROM " + db.recovery + " WHERE account_id = ?")) {
                delete.setLong(1, id);
                delete.executeUpdate();
            }
            if (!hashes.isEmpty()) {
                try (var insert = connection.prepareStatement("INSERT INTO " + db.recovery
                        + " (account_id, token_hash) VALUES (?, ?)")) {
                    insert.setLong(1, id);
                    for (String hash : hashes) {
                        insert.setString(2, hash);
                        insert.addBatch();
                    }
                    insert.executeBatch();
                }
            }
            return true;
        });
    }

    public int remaining(long accountId) throws StoreException {
        return db.run("count recovery codes", connection -> {
            try (var query = connection.prepareStatement("SELECT COUNT(*) FROM " + db.recovery + " WHERE account_id = ?")) {
                query.setLong(1, accountId);
                try (var rows = query.executeQuery()) {
                    rows.next();
                    return rows.getInt(1);
                }
            }
        });
    }

    public Optional<Account> recoveryOwner(String hash) throws StoreException {
        return db.run("verify recovery code", connection -> {
            try (var query = connection.prepareStatement("SELECT a.* FROM " + db.accounts + " a JOIN " + db.recovery
                    + " r ON r.account_id = a.id WHERE r.token_hash = ?")) {
                query.setString(1, hash);
                try (var rows = query.executeQuery()) {
                    if (!rows.next()) return Optional.empty();
                    return Optional.of(SqlAccountStore.account(rows)).filter(a -> a.status() == Account.Status.ACTIVE);
                }
            }
        });
    }
}
