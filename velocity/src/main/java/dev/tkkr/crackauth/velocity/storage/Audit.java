package dev.tkkr.crackauth.velocity.storage;

import org.slf4j.LoggerFactory;

/** Server-selected fields only. Never pass command lines, request bodies, tokens or approval codes. */
public record Audit(long id, long time, Long accountId, String actor, String subject, String action,
                    int status, String address) {
    /** Only server-defined actions can be recorded. Keep the stored spelling stable for older history. */
    public enum Action {
        PASSKEY_ADD, PASSKEY_REMOVE, PASSKEY_SIGNIN, RECOVERY_GENERATE, RECOVERY_DISABLE, RECOVERY_RESET,
        SIGNIN, SIGNUP, SIGNOUT, SIGNOUT_ALL, PLAY, APPROVE, DENY, PASSWORD, RENAME, PASSWORD_RESET,
        REVOKE, REVOKE_GAME, REVOKE_BROWSER, REVOKE_NETWORK, REVOKE_GRANT,
        GAME_PASSWORD, GAME_BROWSER, GAME_TIMEOUT, GAME_REMEMBERED, GAME_GRANT,
        JOIN_BANNED, JOIN_NO_GRANT, JOIN_LOCKED_OUT, JOIN_WRONG_CASE,
        RELOAD_REQUEST, BAN, UNBAN, ADMIN_RENAME, DELETE, INVITE_CREATE, INVITE_REVOKE, RESET_LINK,
        ADMIN_SIGNOUT, PROTECT, UNPROTECT;

        public String key() {
            return name().toLowerCase(java.util.Locale.ROOT).replace('_', '-');
        }
    }

    /** A logging failure must not change a completed action or prevent a disconnect. */
    public static void record(AccountStore store, Long accountId, String actor, String subject, Action action,
                              int status, String address, long now) {
        try {
            store.appendAudit(new Audit(0, now, accountId, actor, subject, action.key(), status, address));
        } catch (StoreException e) {
            LoggerFactory.getLogger(Audit.class).warn("Could not persist CrackAuth audit event {} for account {}",
                    action, accountId, e);
        }
    }
}
