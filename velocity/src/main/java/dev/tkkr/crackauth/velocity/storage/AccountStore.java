package dev.tkkr.crackauth.velocity.storage;

import dev.tkkr.crackauth.velocity.security.AddressPrefix;

import java.util.List;
import java.util.Optional;
import java.util.function.BiPredicate;

/**
 * Accounts, invite links and join grants. Database operations block; callers run them off Velocity's event and network
 * threads. Times are epoch milliseconds.
 */
public interface AccountStore extends AutoCloseable {
    enum CreateResult { CREATED, NAME_TAKEN, INVITE_INVALID, NETWORK_LIMIT }

    enum RenameResult { RENAMED, NAME_TAKEN, NOT_FOUND, STALE }

    void migrate() throws StoreException;

    /** Whether the last schema migration succeeded. Does not contact the database. */
    boolean migrated();

    /** Read-only connectivity and schema check. */
    boolean healthy() throws StoreException;

    record Pool(int active, int idle, int waiting, int maximum) {}
    Optional<Pool> pool();

    Optional<Account> find(String usernameKey) throws StoreException;

    /** The account with this id. */
    Optional<Account> findById(long id) throws StoreException;

    /**
     * Creates an active account and spends one use of the invite in the same transaction. Nothing is created when the
     * invite is unknown, revoked, used up or expired. The account's player id is the offline-mode UUID of its name,
     * so data from before CrackAuth carries over, unless another account already has that id.
     */
    default CreateResult create(String username, String passwordHash, String address, String inviteHash, long now)
            throws StoreException {
        return create(username, passwordHash, address, inviteHash, now, null);
    }

    CreateResult create(String username, String passwordHash, String address, String inviteHash, long now,
                        String network) throws StoreException;

    /** The invite with this token hash, whether or not it is still usable. */
    Optional<Invite> findInvite(String inviteHash) throws StoreException;

    /** Creates an invite and returns its id. A null {@code maxUses} or {@code expiresAt} means no limit. */
    default long createInvite(String inviteHash, Integer maxUses, Long expiresAt, String createdBy, long now)
            throws StoreException {
        return createInvite(inviteHash, maxUses, expiresAt, createdBy, now, Invite.Options.NONE);
    }

    long createInvite(String inviteHash, Integer maxUses, Long expiresAt, String createdBy, long now,
                      Invite.Options options) throws StoreException;

    record InviteInfo(Invite invite, List<String> accounts) {}
    Optional<InviteInfo> inviteInfo(long id, int offset) throws StoreException;

    Credentials credentials();

    boolean redeemRecovery(Account account, String tokenHash, String passwordHash) throws StoreException;


    /** Invites that can still be used, newest first. */
    List<Invite> usableInvites(long now, int limit) throws StoreException;

    /** Revokes an invite so it can't create more accounts, returning whether a usable invite was revoked. */
    boolean revokeInvite(long id, long now) throws StoreException;

    Optional<Account> changeStatus(String usernameKey, Account.Status status) throws StoreException;

    /** Changes an account's name. Its player id, password, grants and browser sessions stay. */
    RenameResult rename(Account expected, String username) throws StoreException;

    record Revoked(int browsers, int remembered) {}

    /** Returns null for a missing account, stale credential version or inactive requesting browser. */
    Revoked changePassword(long id, String hash, long version, Long keepSession) throws StoreException;

    /** Replace any previous link without changing credentials or signing anyone out. */
    Optional<Account> issueReset(String usernameKey, String tokenHash, long expiresAt) throws StoreException;

    Optional<Account> findReset(String tokenHash, long now) throws StoreException;

    /** Spend the link, change the password and revoke all access in one transaction. */
    boolean redeemReset(Account account, String tokenHash, String passwordHash) throws StoreException;

    boolean rehash(Account account, String hash) throws StoreException;

    Revoked revokeAccess(long id) throws StoreException;

    Optional<Account> deleteAccount(String usernameKey) throws StoreException;

    enum AccessKind { BROWSER, NETWORK, GRANT }

    record Access(AccessKind kind, long id, String address, long created, long lastSeen,
                  long expires, String userAgent, boolean persistent) {}

    List<Access> access(long accountId, AddressPrefix prefix, long now) throws StoreException;

    boolean revokeOne(long accountId, AccessKind kind, long id, AddressPrefix prefix, long now) throws StoreException;

    void appendAudit(Audit event) throws StoreException;

    /** Newest first. A null account ID is reserved for the administrator's global view. */
    List<Audit> audit(Long accountId, long since, long before, int limit) throws StoreException;

    void purgeAudit(long before) throws StoreException;

    void recordLogin(long accountId, String address, long now) throws StoreException;

    /** Authorizes joins for the account from {@code address} until {@code expiresAt}. */
    void createGrant(long accountId, long version, byte[] address, long expiresAt, long now) throws StoreException;

    /**
     * Spends one unexpired, unused grant for the account whose address {@code matches} the connecting address,
     * newest first, and returns whether one was spent. Two connections can never spend the same grant.
     */
    boolean consumeGrant(long accountId, byte[] address, BiPredicate<byte[], byte[]> matches, long now)
            throws StoreException;

    /**
     * Remembers that the account logged in, in game, from {@code address} until {@code expiresAt}, so joins from the
     * same network can skip the login until then.
     */
    void rememberLogin(long accountId, long version, byte[] address, AddressPrefix prefix, long expiresAt, long now)
            throws StoreException;

    /** Whether the account logged in, in game, from an address that {@code matches} this one, and that is remembered. */
    boolean loginRemembered(long accountId, byte[] address, BiPredicate<byte[], byte[]> matches, long now)
            throws StoreException;

    /** Signs a browser in: stores the hash of its cookie token and returns the session's id. */
    default long createWebSession(String tokenHash, long accountId, long version, long expiresAt, boolean persistent, String address,
                          String userAgent, long now) throws StoreException {
        return createWebSession(tokenHash, accountId, version, expiresAt, persistent, address, userAgent, now, null);
    }

    long createWebSession(String tokenHash, long accountId, long version, long expiresAt, boolean persistent, String address,
                          String userAgent, long now, Credentials.Use use) throws StoreException;

    /** The unexpired session with this token hash, with its account. */
    Optional<WebSession> findWebSession(String tokenHash, long now) throws StoreException;

    /** Records that a session was used and moves its expiry. */
    void touchWebSession(long id, long expiresAt, long now) throws StoreException;

    /** Signs one browser out. */
    void endWebSession(long id) throws StoreException;

    /** How many browsers are signed in to the account. */
    int countWebSessions(long accountId, long now) throws StoreException;

    /**
     * Remembers that a Mojang account used this name on the proxy. Such names can never be used for cracked access,
     * even after the Mojang account is renamed, so nobody can pick up a name other players know as a premium player.
     */
    void protectName(String username, java.util.UUID premiumId, long now) throws StoreException;

    /** Whether a premium player has used this name on the proxy. */
    boolean nameProtected(String usernameKey) throws StoreException;

    /** Stops protecting a name, so it can be registered again. */
    boolean unprotectName(String usernameKey) throws StoreException;

    /** Deletes expired and spent grants, expired remembered logins and expired browser sessions. Invites are kept. */
    void purge(long now) throws StoreException;

    @Override
    void close();
}
