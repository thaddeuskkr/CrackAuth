package dev.tkkr.crackauth.velocity.storage;

import dev.tkkr.crackauth.common.Usernames;
import dev.tkkr.crackauth.velocity.security.AddressPrefix;
import dev.tkkr.crackauth.velocity.security.InviteTokens;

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

/** {@link AccountStore} on MariaDB or MySQL. The SQL also runs on H2 in MariaDB mode, which the tests use. */
public final class SqlAccountStore implements AccountStore {
    private static final SecureRandom RANDOM = new SecureRandom();

    private final SqlDatabase db;
    private final SqlAccess access;
    private final SqlCredentials credentials;

    @Override
    public Credentials credentials() {
        return credentials;
    }

    public SqlAccountStore(DataSource source, AutoCloseable closer, String tablePrefix) {
        db = new SqlDatabase(source, closer, tablePrefix);
        access = new SqlAccess(db);
        credentials = new SqlCredentials(db);
    }

    @Override
    public boolean migrated() {
        return db.migrated();
    }

    @Override
    public Optional<Pool> pool() {
        return db.pool();
    }

    @Override
    public boolean healthy() throws StoreException {
        return db.healthy();
    }

    @Override
    public void migrate() throws StoreException {
        db.migrate();
    }

    @Override
    public void close() {
        db.close();
    }

    @Override
    public Optional<Account> find(String usernameKey) throws StoreException {
        return db.run("look up an account", connection -> {
            try (PreparedStatement statement = connection.prepareStatement(
                    "SELECT * FROM " + db.accounts + " WHERE username_key = ?")) {
                statement.setString(1, usernameKey);
                try (ResultSet rows = statement.executeQuery()) {
                    return rows.next() ? Optional.of(account(rows)) : Optional.empty();
                }
            }
        });
    }

    @Override
    public Optional<Account> findById(long id) throws StoreException {
        return db.run("look up an account", connection -> {
            try (PreparedStatement statement = connection.prepareStatement(
                    "SELECT * FROM " + db.accounts + " WHERE id = ?")) {
                statement.setLong(1, id);
                try (ResultSet rows = statement.executeQuery()) {
                    return rows.next() ? Optional.of(account(rows)) : Optional.empty();
                }
            }
        });
    }

    @Override
    public CreateResult create(String username, String passwordHash, String address, String inviteHash, long now,
                               String network)
            throws StoreException {
        return db.transaction("create an account", connection -> {
            long inviteId;
            try (PreparedStatement select = connection.prepareStatement("SELECT id, restricted_name, network_limit FROM " + db.invites
                    + " WHERE token_hash = ? AND revoked_at IS NULL AND (max_uses IS NULL OR uses < max_uses)"
                    + " AND (expires_at IS NULL OR expires_at > ?) FOR UPDATE")) {
                select.setString(1, inviteHash);
                select.setLong(2, now);
                try (ResultSet rows = select.executeQuery()) {
                    if (!rows.next()) {
                        return CreateResult.INVITE_INVALID;
                    }
                    inviteId = rows.getLong(1);
                    String required = rows.getString(2);
                    if (required != null && !required.equals(username)) {
                        return CreateResult.INVITE_INVALID;
                    }
                    int limit = rows.getInt(3);
                    if (limit > 0 && network == null) return CreateResult.INVITE_INVALID;
                    if (limit > 0 && !useNetwork(connection, inviteId, network, limit)) {
                        return CreateResult.NETWORK_LIMIT;
                    }
                }
            }
            // The request timestamp predates the Mojang lookup, password hashing and any wait for the invite lock.
            try (PreparedStatement spend = connection.prepareStatement("UPDATE " + db.invites
                    + " SET uses = uses + 1 WHERE id = ? AND revoked_at IS NULL AND (max_uses IS NULL OR uses < max_uses)"
                    + " AND (expires_at IS NULL OR expires_at > ?)")) {
                spend.setLong(1, inviteId);
                spend.setLong(2, System.currentTimeMillis());
                if (spend.executeUpdate() != 1) {
                    return CreateResult.INVITE_INVALID;
                }
            }
            // A renamed account may still have the id this name maps to; then the new account gets a fresh one.
            UUID playerId = Usernames.offlineId(username);
            if (playerIdTaken(db, connection, playerId)) {
                playerId = randomPlayerId();
            }
            try (PreparedStatement insert = connection.prepareStatement("INSERT INTO " + db.accounts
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

    // The parent invite is locked. Roll back the counter with the signup on any failure.
    private boolean useNetwork(Connection connection, long id, String network, int limit) throws SQLException {
        String hash = InviteTokens.hash(id + ":" + network);
        try (PreparedStatement query = connection.prepareStatement("SELECT uses FROM " + db.inviteNetworks
                + " WHERE invite_id = ? AND network_hash = ? FOR UPDATE")) {
            query.setLong(1, id);
            query.setString(2, hash);
            try (ResultSet rows = query.executeQuery()) {
                if (rows.next() && rows.getInt(1) >= limit) {
                    return false;
                }
            }
        }
        try (PreparedStatement update = connection.prepareStatement("INSERT INTO " + db.inviteNetworks
                + " (invite_id, network_hash, uses) VALUES (?, ?, 1) ON DUPLICATE KEY UPDATE uses = uses + 1")) {
            update.setLong(1, id);
            update.setString(2, hash);
            update.executeUpdate();
        }
        return true;
    }

    @Override
    public Optional<InviteInfo> inviteInfo(long id, int offset) throws StoreException {
        return db.run("inspect an invite", connection -> {
            Invite invite;
            try (var query = connection.prepareStatement("SELECT * FROM " + db.invites + " WHERE id = ?")) {
                query.setLong(1, id);
                try (var rows = query.executeQuery()) {
                    if (!rows.next()) return Optional.empty();
                    invite = invite(rows);
                }
            }
            List<String> names = new ArrayList<>();
            try (var query = connection.prepareStatement("SELECT username FROM " + db.accounts
                    + " WHERE invite_id = ? ORDER BY id LIMIT 21 OFFSET ?")) {
                query.setLong(1, id);
                query.setInt(2, offset);
                try (var rows = query.executeQuery()) {
                    while (rows.next()) names.add(rows.getString(1));
                }
            }
            return Optional.of(new InviteInfo(invite, names));
        });
    }

    @Override
    public Optional<Invite> findInvite(String inviteHash) throws StoreException {
        return db.run("look up an invite", connection -> {
            try (PreparedStatement statement = connection.prepareStatement(
                    "SELECT * FROM " + db.invites + " WHERE token_hash = ?")) {
                statement.setString(1, inviteHash);
                try (ResultSet rows = statement.executeQuery()) {
                    return rows.next() ? Optional.of(invite(rows)) : Optional.empty();
                }
            }
        });
    }

    @Override
    public long createInvite(String inviteHash, Integer maxUses, Long expiresAt, String createdBy, long now,
                             Invite.Options options)
            throws StoreException {
        return db.run("create an invite", connection -> {
            try (PreparedStatement statement = connection.prepareStatement("INSERT INTO " + db.invites
                    + " (token_hash, max_uses, uses, expires_at, created_by, created_at, restricted_name, description, network_limit)"
                    + " VALUES (?, ?, 0, ?, ?, ?, ?, ?, ?)",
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
                statement.setString(6, options.username());
                statement.setString(7, options.description());
                statement.setObject(8, options.networkLimit(), Types.INTEGER);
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
        return db.run("list invites", connection -> {
            try (PreparedStatement statement = connection.prepareStatement("SELECT * FROM " + db.invites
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
        return db.run("revoke an invite", connection -> {
            try (PreparedStatement statement = connection.prepareStatement("UPDATE " + db.invites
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
    public Optional<Account> changeStatus(String usernameKey, Account.Status status) throws StoreException {
        return db.transaction("change an account's status", connection -> {
            Account account = lockAccount(connection, usernameKey);
            if (account == null) {
                return Optional.empty();
            }
            try (PreparedStatement statement = connection.prepareStatement(
                    "UPDATE " + db.accounts + " SET status = ? WHERE id = ?")) {
                statement.setString(1, status.name());
                statement.setLong(2, account.id());
                statement.executeUpdate();
            }
            if (status != Account.Status.ACTIVE || account.status() != Account.Status.ACTIVE) {
                revoke(connection, account.id(), null);
            }
            return Optional.of(account);
        }, Optional::isPresent);
    }

    private Account lockAccount(Connection connection, String key) throws SQLException {
        try (PreparedStatement query = connection.prepareStatement(
                "SELECT * FROM " + db.accounts + " WHERE username_key = ? FOR UPDATE")) {
            query.setString(1, key);
            try (ResultSet rows = query.executeQuery()) {
                return rows.next() ? account(rows) : null;
            }
        }
    }

    @Override
    public RenameResult rename(Account expected, String username) throws StoreException {
        return db.transaction("rename an account", connection -> {
            // Java compares exact case even on a case-insensitive database collation.
            Account current = lockAccount(connection, Usernames.key(expected.username()));
            if (current == null || current.id() != expected.id()) {
                return RenameResult.NOT_FOUND;
            }
            if (!expected.username().equals(current.username()) || current.authVersion() != expected.authVersion()
                    || current.status() != expected.status()) {
                return RenameResult.STALE;
            }
            try (PreparedStatement statement = connection.prepareStatement(
                    "UPDATE " + db.accounts + " SET username = ?, username_key = ? WHERE id = ?")) {
                statement.setString(1, username);
                statement.setString(2, Usernames.key(username));
                statement.setLong(3, expected.id());
                return statement.executeUpdate() == 1 ? RenameResult.RENAMED : RenameResult.NOT_FOUND;
            } catch (SQLException e) {
                if (e.getSQLState() != null && e.getSQLState().startsWith("23")) {
                    return RenameResult.NAME_TAKEN;
                }
                throw e;
            }
        }, result -> result == RenameResult.RENAMED);
    }

    @Override
    public Revoked changePassword(long id, String hash, long version, Long keepSession) throws StoreException {
        return db.transaction("change a password", connection -> {
            try (PreparedStatement update = connection.prepareStatement("UPDATE " + db.accounts
                    + " SET password_hash = ? WHERE id = ? AND auth_version = ?")) {
                update.setString(1, hash);
                update.setLong(2, id);
                update.setLong(3, version);
                if (update.executeUpdate() != 1) {
                    return null;
                }
            }
            // The update holds the account lock. Roll it back if this browser lost access during hashing.
            if (keepSession != null && !db.lockBrowser(connection, id, keepSession)) {
                return null;
            }
            clear(connection, db.recovery, id, null);
            return revoke(connection, id, keepSession);
        }, changed -> changed != null);
    }

    @Override
    public Optional<Account> issueReset(String usernameKey, String tokenHash, long expiresAt) throws StoreException {
        return db.transaction("issue a password reset link", connection -> {
            Account account = lockAccount(connection, usernameKey);
            if (account == null || account.status() != Account.Status.ACTIVE) {
                return Optional.empty();
            }
            clear(connection, db.resets, account.id(), null);
            try (PreparedStatement insert = connection.prepareStatement("INSERT INTO " + db.resets
                    + " (account_id, token_hash, expires_at) VALUES (?, ?, ?)")) {
                insert.setLong(1, account.id());
                insert.setString(2, tokenHash);
                insert.setLong(3, expiresAt);
                insert.executeUpdate();
            }
            return Optional.of(account);
        }, Optional::isPresent);
    }

    @Override
    public Optional<Account> findReset(String tokenHash, long now) throws StoreException {
        return db.run("check a password reset link", connection -> {
            try (PreparedStatement query = connection.prepareStatement("SELECT a.* FROM " + db.resets
                    + " r JOIN " + db.accounts + " a ON a.id = r.account_id WHERE r.token_hash = ? AND r.expires_at > ?")) {
                query.setString(1, tokenHash);
                query.setLong(2, now);
                try (ResultSet rows = query.executeQuery()) {
                    if (rows.next()) {
                        Account account = account(rows);
                        if (account.status() == Account.Status.ACTIVE) {
                            return Optional.of(account);
                        }
                    }
                    return Optional.empty();
                }
            }
        });
    }

    @Override
    public boolean redeemReset(Account account, String tokenHash, String passwordHash) throws StoreException {
        return reset(account, tokenHash, passwordHash, false);
    }

    @Override
    public boolean redeemRecovery(Account account, String tokenHash, String passwordHash) throws StoreException {
        return reset(account, tokenHash, passwordHash, true);
    }

    private boolean reset(Account account, String tokenHash, String passwordHash, boolean recovery) throws StoreException {
        return db.transaction("reset the password", connection -> {
            // Always lock the account first, as issuance and all other revocations do. Policy used this exact name.
            Account current = lockAccount(connection, Usernames.key(account.username()));
            if (current == null || current.id() != account.id() || current.status() != Account.Status.ACTIVE
                    || current.authVersion() != account.authVersion() || !current.username().equals(account.username())) {
                return false;
            }
            try (PreparedStatement spend = connection.prepareStatement("DELETE FROM " + (recovery ? db.recovery : db.resets)
                    + " WHERE account_id = ? AND token_hash = ?" + (recovery ? "" : " AND expires_at > ?"))) {
                spend.setLong(1, account.id());
                spend.setString(2, tokenHash);
                if (!recovery) spend.setLong(3, System.currentTimeMillis()); // Check again after hashing and waiting for the lock.
                if (spend.executeUpdate() != 1) {
                    return false;
                }
            }
            try (PreparedStatement update = connection.prepareStatement(
                    "UPDATE " + db.accounts + " SET password_hash = ? WHERE id = ?")) {
                update.setString(1, passwordHash);
                update.setLong(2, account.id());
                update.executeUpdate();
            }
            clear(connection, db.passkeys, account.id(), null);
            if (!recovery) clear(connection, db.recovery, account.id(), null);
            revoke(connection, account.id(), null);
            return true;
        }, changed -> changed);
    }

    @Override
    public boolean rehash(Account account, String hash) throws StoreException {
        return db.transaction("upgrade a password hash", connection -> {
            Account current = lockAccount(connection, Usernames.key(account.username()));
            if (current == null || current.id() != account.id() || current.status() != Account.Status.ACTIVE
                    || current.authVersion() != account.authVersion()
                    || !current.passwordHash().equals(account.passwordHash())) {
                return false;
            }
            try (PreparedStatement update = connection.prepareStatement(
                    "UPDATE " + db.accounts + " SET password_hash = ? WHERE id = ?")) {
                update.setString(1, hash);
                update.setLong(2, account.id());
                return update.executeUpdate() == 1;
            }
        }, changed -> changed);
    }

    @Override
    public Revoked revokeAccess(long id) throws StoreException {
        return db.transaction("revoke access", connection -> revoke(connection, id, null), ignored -> true);
    }

    private Revoked revoke(Connection connection, long id, Long keepSession) throws SQLException {
        try (PreparedStatement bump = connection.prepareStatement(
                "UPDATE " + db.accounts + " SET auth_version = auth_version + 1 WHERE id = ?")) {
            bump.setLong(1, id);
            bump.executeUpdate();
        }
        clear(connection, db.resets, id, null);
        clear(connection, db.grants, id, null);
        int forgotten = clear(connection, db.remembered, id, null);
        return new Revoked(clear(connection, db.webSessions, id, keepSession), forgotten);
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

    @Override
    public Optional<Account> deleteAccount(String usernameKey) throws StoreException {
        return db.transaction("delete an account", connection -> {
            Account account = lockAccount(connection, usernameKey);
            if (account == null) {
                return Optional.empty();
            }
            try (PreparedStatement reserve = connection.prepareStatement(
                    "INSERT INTO " + db.retired + " (player_id) VALUES (?)")) {
                reserve.setString(1, account.playerId().toString());
                reserve.executeUpdate();
            }
            clear(connection, db.passkeys, account.id(), null);
            clear(connection, db.recovery, account.id(), null);
            revoke(connection, account.id(), null);
            try (PreparedStatement delete = connection.prepareStatement("DELETE FROM " + db.accounts + " WHERE id = ?")) {
                delete.setLong(1, account.id());
                return delete.executeUpdate() == 1 ? Optional.of(account) : Optional.empty();
            }
        }, Optional::isPresent);
    }

    @Override
    public void appendAudit(Audit event) throws StoreException {
        db.run("write an audit event", connection -> {
            try (PreparedStatement insert = connection.prepareStatement("INSERT INTO " + db.auditLog
                    + " (created_at, account_id, actor, subject, action_name, result_code, address)"
                    + " VALUES (?, ?, ?, ?, ?, ?, ?)")) {
                insert.setLong(1, event.time());
                if (event.accountId() == null) {
                    insert.setNull(2, Types.BIGINT);
                } else {
                    insert.setLong(2, event.accountId());
                }
                insert.setString(3, event.actor());
                insert.setString(4, event.subject());
                insert.setString(5, event.action());
                insert.setInt(6, event.status());
                insert.setString(7, event.address());
                insert.executeUpdate();
            }
            return null;
        });
    }

    @Override
    public List<Audit> audit(Long accountId, long since, long before, int limit) throws StoreException {
        return db.run("read audit events", connection -> {
            List<Audit> events = new ArrayList<>();
            try (PreparedStatement query = connection.prepareStatement("SELECT * FROM " + db.auditLog
                    + " WHERE created_at >= ? AND id < ?" + (accountId == null ? "" : " AND account_id = ?")
                    + " ORDER BY id DESC LIMIT ?")) {
                query.setLong(1, since);
                query.setLong(2, before);
                int index = 3;
                if (accountId != null) {
                    query.setLong(index++, accountId);
                }
                query.setInt(index, limit);
                try (ResultSet rows = query.executeQuery()) {
                    while (rows.next()) {
                        events.add(new Audit(rows.getLong("id"), rows.getLong("created_at"),
                                nullableLong(rows, "account_id"), rows.getString("actor"), rows.getString("subject"),
                                rows.getString("action_name"), rows.getInt("result_code"), rows.getString("address")));
                    }
                }
            }
            return events;
        });
    }

    @Override
    public void purgeAudit(long before) throws StoreException {
        db.run("remove old audit events", connection -> {
            try (PreparedStatement delete = connection.prepareStatement("DELETE FROM " + db.auditLog + " WHERE created_at < ?")) {
                delete.setLong(1, before);
                delete.executeUpdate();
            }
            return null;
        });
    }

    @Override
    public void recordLogin(long accountId, String address, long now) throws StoreException {
        db.run("record a login", connection -> {
            try (PreparedStatement statement = connection.prepareStatement("UPDATE " + db.accounts
                    + " SET last_login_at = ?, last_login_address = ? WHERE id = ?"
                    + " AND (last_login_at IS NULL OR last_login_at <= ?)")) {
                statement.setLong(1, now);
                statement.setString(2, address);
                statement.setLong(3, accountId);
                statement.setLong(4, now);
                statement.executeUpdate();
            }
            return null;
        });
    }

    @Override
    public void protectName(String username, java.util.UUID premiumId, long now) throws StoreException {
        db.run("protect a premium name", connection -> {
            try (PreparedStatement update = connection.prepareStatement("UPDATE " + db.protectedNames
                    + " SET username = ?, premium_id = ?, last_seen_at = ? WHERE username_key = ?")) {
                update.setString(1, username);
                update.setString(2, premiumId.toString());
                update.setLong(3, now);
                update.setString(4, Usernames.key(username));
                if (update.executeUpdate() == 1) {
                    return null;
                }
            }
            try (PreparedStatement insert = connection.prepareStatement("INSERT INTO " + db.protectedNames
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
        return db.run("check a protected name", connection -> {
            try (PreparedStatement statement = connection.prepareStatement(
                    "SELECT 1 FROM " + db.protectedNames + " WHERE username_key = ?")) {
                statement.setString(1, usernameKey);
                try (ResultSet rows = statement.executeQuery()) {
                    return rows.next();
                }
            }
        });
    }

    @Override
    public boolean unprotectName(String usernameKey) throws StoreException {
        return db.run("unprotect a name", connection -> {
            try (PreparedStatement statement = connection.prepareStatement(
                    "DELETE FROM " + db.protectedNames + " WHERE username_key = ?")) {
                statement.setString(1, usernameKey);
                return statement.executeUpdate() == 1;
            }
        });
    }

    @Override
    public void purge(long now) throws StoreException {
        db.run("remove expired grants and sessions", connection -> {
            try (PreparedStatement statement = connection.prepareStatement(
                    "DELETE FROM " + db.grants + " WHERE expires_at <= ? OR used_at IS NOT NULL")) {
                statement.setLong(1, now);
                statement.executeUpdate();
            }
            for (String table : List.of(db.webSessions, db.remembered, db.resets)) {
                try (PreparedStatement statement = connection.prepareStatement(
                        "DELETE FROM " + table + " WHERE expires_at <= ?")) {
                    statement.setLong(1, now);
                    statement.executeUpdate();
                }
            }
            return null;
        });
    }

    static boolean playerIdTaken(SqlDatabase db, Connection connection, UUID playerId) throws SQLException {
        try (PreparedStatement select = connection.prepareStatement(
                "SELECT 1 FROM " + db.accounts + " WHERE player_id = ? UNION ALL SELECT 1 FROM " + db.retired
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

    static Account account(ResultSet rows) throws SQLException {
        // Only migration may fill missing IDs, after checking both live and retired identities.
        String stored = rows.getString("player_id");
        UUID playerId;
        try {
            playerId = stored == null ? null : UUID.fromString(stored);
        } catch (IllegalArgumentException e) {
            throw new SQLException("Invalid player_id for account " + rows.getLong("id"));
        }
        if (!Usernames.isOfflineId(playerId) || !playerId.toString().equalsIgnoreCase(stored)) {
            throw new SQLException("Expected a version 3 player_id for account " + rows.getLong("id"));
        }
        return new Account(
                rows.getLong("id"),
                playerId,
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
                nullableLong(rows, "revoked_at"), rows.getString("created_by"), rows.getLong("created_at"),
                new Invite.Options(rows.getString("restricted_name"), rows.getString("description"),
                        rows.getObject("network_limit", Integer.class)));
    }

    static Account.Status status(String value) {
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

    @Override
    public List<Access> access(long accountId, AddressPrefix prefix, long now) throws StoreException {
        return access.access(accountId, prefix, now);
    }

    @Override
    public boolean revokeOne(long accountId, AccessKind kind, long id, AddressPrefix prefix, long now)
            throws StoreException {
        return access.revokeOne(accountId, kind, id, prefix, now);
    }

    @Override
    public void createGrant(long accountId, long version, byte[] address, long expiresAt, long now) throws StoreException {
        access.createGrant(accountId, version, address, expiresAt, now);
    }

    @Override
    public boolean consumeGrant(long accountId, byte[] address, BiPredicate<byte[], byte[]> matches, long now)
            throws StoreException {
        return access.consumeGrant(accountId, address, matches, now);
    }

    @Override
    public void rememberLogin(long accountId, long version, byte[] address, AddressPrefix prefix,
                              long expiresAt, long now) throws StoreException {
        access.rememberLogin(accountId, version, address, prefix, expiresAt, now);
    }

    @Override
    public boolean loginRemembered(long accountId, byte[] address, BiPredicate<byte[], byte[]> matches, long now)
            throws StoreException {
        return access.loginRemembered(accountId, address, matches, now);
    }

    @Override
    public long createWebSession(String tokenHash, long accountId, long version, long expiresAt, boolean persistent, String address,
                                 String userAgent, long now, Credentials.Use use) throws StoreException {
        return access.createWebSession(tokenHash, accountId, version, expiresAt, persistent, address, userAgent, now, use);
    }

    @Override
    public Optional<WebSession> findWebSession(String tokenHash, long now) throws StoreException {
        return access.findWebSession(tokenHash, now);
    }

    @Override
    public void touchWebSession(long id, long expiresAt, long now) throws StoreException {
        access.touchWebSession(id, expiresAt, now);
    }

    @Override
    public void endWebSession(long id) throws StoreException {
        access.endWebSession(id);
    }

    @Override
    public int countWebSessions(long accountId, long now) throws StoreException {
        return access.countWebSessions(accountId, now);
    }
}
