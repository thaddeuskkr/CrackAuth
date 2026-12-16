package dev.tkkr.crackauth.velocity.storage;

import java.util.UUID;

/**
 * A cracked-access account, keyed by its username without regard to case. {@code playerId} is the UUID the player
 * has in game. It never changes, so renaming the account keeps everything the servers store under it.
 */
public record Account(
        long id,
        UUID playerId,
        String username,
        String passwordHash,
        Status status,
        long createdAt,
        String createdAddress,
        Long inviteId,
        Long lastLoginAt,
        String lastLoginAddress,
        long authVersion
) {
    public enum Status {
        /** May join. */
        ACTIVE,
        /** Disabled by an administrator. Cannot join or authorize joins. */
        DISABLED
    }
}
