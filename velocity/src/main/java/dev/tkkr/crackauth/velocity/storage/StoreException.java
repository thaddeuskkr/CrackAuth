package dev.tkkr.crackauth.velocity.storage;

/** A database operation failed. */
public final class StoreException extends Exception {
    public StoreException(String message, Throwable cause) {
        super(message, cause);
    }
}
