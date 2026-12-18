package dev.tkkr.crackauth.velocity.storage;

/**
 * An invite link. Only a hash of its token is stored. {@code maxUses} and {@code expiresAt} are null when the invite
 * has no limit of that kind.
 */
public record Invite(
        long id,
        Integer maxUses,
        int uses,
        Long expiresAt,
        Long revokedAt,
        String createdBy,
        long createdAt,
        Options options
) {
    public record Options(String username, String description, Integer networkLimit) {
        public static final Options NONE = new Options(null, null, null);
    }

    /** Uses left, or null when unlimited. */
    public Integer usesLeft() {
        return maxUses == null ? null : Math.max(0, maxUses - uses);
    }

    public boolean usable(long now) {
        return revokedAt == null && (maxUses == null || uses < maxUses) && (expiresAt == null || expiresAt > now);
    }
}
