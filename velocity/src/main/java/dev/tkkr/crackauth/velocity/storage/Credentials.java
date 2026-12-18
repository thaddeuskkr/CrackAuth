package dev.tkkr.crackauth.velocity.storage;

import java.util.List;
import java.util.Optional;

/** Public keys and hashed recovery codes. Public credential IDs are opaque binary values. */
public interface Credentials {
    record Key(long accountId, byte[] id, byte[] handle, byte[] cose, long counter, String label,
               long created, Long lastUsed) {}
    record Use(Key key, long counter) {}

    List<Key> keys(long accountId) throws StoreException;
    Optional<Key> find(byte[] id) throws StoreException;
    boolean add(WebSession session, Key key) throws StoreException;
    boolean remove(WebSession session, byte[] id) throws StoreException;
    boolean replaceCodes(WebSession session, List<String> hashes) throws StoreException;
    int remaining(long accountId) throws StoreException;
    Optional<Account> recoveryOwner(String hash) throws StoreException;
}
