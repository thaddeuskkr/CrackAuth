package dev.tkkr.crackauth.velocity.web;

import java.util.Optional;
import java.util.UUID;

/** Connections waiting in game for their player to approve them on the website. */
public interface Connections {
    record Pending(String code, String server) {}

    default Optional<Pending> pending(dev.tkkr.crackauth.velocity.storage.Account account) {
        return Optional.empty();
    }

    record Game(String id, String address, long joinedAt, boolean authenticated) {}

    default Optional<Game> game(UUID playerId, long accountId) {
        return Optional.empty();
    }

    default boolean disconnect(UUID playerId, long accountId, String connectionId) {
        return false;
    }

    /** A locked connection, as the approval page describes it. */
    record Waiting(long accountId, String username, byte[] address, long joinedAt, long expiresAt) {
    }

    /** The connection waiting with this code, typed with or without the dash. */
    Optional<Waiting> waiting(String code);

    /** Lets the connection play, if it is still waiting and belongs to the account. Returns whether it did. */
    boolean approve(String code, long accountId);

    /** Disconnects the connection, if it is still waiting and belongs to the account. Returns whether it did. */
    boolean deny(String code, long accountId);

    /** Ends the local game connection after revoking all access. */
    void revoked(UUID playerId);

    /** Disconnects the player with this id, if they're online, because their account now has another name. */
    void renamed(UUID playerId, String username);

    /** No connection ever waits; for when the website runs without the proxy, as in tests. */
    Connections NONE = new Connections() {
        @Override
        public Optional<Waiting> waiting(String code) {
            return Optional.empty();
        }

        @Override
        public boolean approve(String code, long accountId) {
            return false;
        }

        @Override
        public boolean deny(String code, long accountId) {
            return false;
        }

        @Override
        public void revoked(UUID playerId) {
        }

        @Override
        public void renamed(UUID playerId, String username) {
        }
    };
}
