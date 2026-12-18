package dev.tkkr.crackauth.velocity.gate;

import dev.tkkr.crackauth.common.Usernames;
import dev.tkkr.crackauth.velocity.mojang.NameGuard;
import dev.tkkr.crackauth.velocity.storage.Account;
import dev.tkkr.crackauth.velocity.storage.AccountStore;
import dev.tkkr.crackauth.velocity.storage.StoreException;

/**
 * Changes an account's name. The account keeps its player id, so the player keeps everything the servers store under
 * their UUID. The new name has to meet the same rules as a new account's: valid, not another account's, and never one
 * a Minecraft account has or that a premium player has used here. Blocks on the database and on Mojang.
 */
public final class AccountRenamer {
    /** What happened: an HTTP-style status, a plain-text message, and the renamed account when it worked. */
    public record Result(int status, String message, Account account) {
        public boolean ok() {
            return status == 200;
        }

        static Result error(int status, String message) {
            return new Result(status, message, null);
        }
    }

    private final AccountStore store;
    private final NameGuard names;

    public AccountRenamer(AccountStore store, NameGuard names) {
        this.store = store;
        this.names = names;
    }

    public Result rename(Account account, String username, long now) throws StoreException {
        if (!Usernames.valid(username)) {
            return Result.error(400, "Names are 3 to 16 letters, digits and underscores.");
        }
        if (account.username().equals(username)) {
            return Result.error(400, "That's already the account's name.");
        }
        boolean caseOnly = Usernames.key(account.username()).equals(Usernames.key(username));
        if (!caseOnly && store.find(Usernames.key(username)).isPresent()) {
            return Result.error(409, "That name is taken.");
        }
        // Mojang names ignore case, so this also stops a new capitalisation of a name a Minecraft account has.
        switch (names.check(username, now)) {
            case PREMIUM -> {
                return Result.error(409, "That name belongs to a Minecraft account, so it can't be used here. "
                        + "Pick another name.");
            }
            case UNKNOWN -> {
                return Result.error(503, "Couldn't check the name with Mojang. Try again in a minute.");
            }
            case FREE -> {
            }
        }
        return switch (store.rename(account, username)) {
            case RENAMED -> store.findById(account.id())
                    .map(renamed -> new Result(200, "Renamed to " + username + ".", renamed))
                    .orElseGet(() -> Result.error(404, "That account doesn't exist any more."));
            case STALE -> Result.error(409, "Account changed. Please sign in again.");
            case NAME_TAKEN -> Result.error(409, "That name is taken.");
            case NOT_FOUND -> Result.error(404, "That account doesn't exist any more.");
        };
    }
}
