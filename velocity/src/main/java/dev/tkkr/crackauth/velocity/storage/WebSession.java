package dev.tkkr.crackauth.velocity.storage;

/** A browser signed in to an account, found by the hash of its cookie. */
public record WebSession(long id, Account account, long createdAt, long lastSeenAt, long expiresAt, boolean persistent) {
}
