package dev.tkkr.crackauth.velocity.security;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PasswordHasherTest {
    private final PasswordHasher hasher = new PasswordHasher(19456, 2, 1);

    @Test
    void hashesWithTheConfiguredArgon2idParameters() {
        String hash = hasher.hash("correct horse battery staple");

        assertTrue(hash.startsWith("$argon2id$v=19$m=19456,t=2,p=1$"), hash);
        assertTrue(hasher.verify("correct horse battery staple", hash));
        assertFalse(hasher.verify("correct horse battery stapl", hash));
        assertFalse(hasher.needsRehash(hash));
    }

    @Test
    void verifiesAnArgon2idHashMadeByNode() {
        // node: crypto.argon2Sync("argon2id", {message, nonce: "somesaltsomesalt", memory: 19456, passes: 2, ...})
        String node = "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$ISO7kkvFzh19GM8qB7patN3C3Y9HHsjlVTfEZ9T600Y";

        assertTrue(hasher.verify("correct horse battery staple", node));
        assertFalse(hasher.verify("Correct horse battery staple", node));
        assertFalse(hasher.needsRehash(node));
    }

    @Test
    void verifiesTheReferenceArgon2iExample() {
        // The example from the Argon2 reference implementation's README.
        String reference = "$argon2i$v=19$m=65536,t=2,p=4$c29tZXNhbHQ$RdescudvJCsgt3ub+b+dWRWJTmaaJObG";

        assertTrue(hasher.verify("password", reference));
        assertTrue(hasher.needsRehash(reference));
    }

    @Test
    void verifiesBcryptForImportedAccounts() {
        // A long-standing bcrypt test vector: password "U*U", cost 5.
        String bcrypt = "$2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW";

        assertTrue(hasher.verify("U*U", bcrypt));
        assertFalse(hasher.verify("U*V", bcrypt));
        assertTrue(hasher.needsRehash(bcrypt));
    }

    @Test
    void neverMatchesMalformedOrHostileHashes() {
        assertFalse(hasher.verify("x", null));
        assertFalse(hasher.verify("x", ""));
        assertFalse(hasher.verify("x", "plaintext"));
        assertFalse(hasher.verify("x", "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHQ"));
        assertFalse(hasher.verify("x", "$argon2id$v=19$m=999999999,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$AAAAAAAAAAAAAAAAAAAAAA"));
        assertFalse(hasher.verify("x", "$argon2id$v=19$m=19456,t=999,p=1$c29tZXNhbHRzb21lc2FsdA$AAAAAAAAAAAAAAAAAAAAAA"));
        assertFalse(hasher.verify("x", "$argon2id$v=19$m=19456,t=2,p=1$!!!$AAAAAAAAAAAAAAAAAAAAAA"));
        assertFalse(hasher.verify("x", "$scrypt$ln=16,r=8,p=1$aM15713r3Xsvxbi31lqr1Q$nFNh2CVHVjNldFVKDHDlm4CbdRSCdEBsjjJxD+iCs5E"));
        assertFalse(hasher.verify("x", "$2a$05$short"));
    }

    @Test
    void asksForARehashWhenTheCostChanges() {
        String hash = new PasswordHasher(8192, 1, 1).hash("pw-pw-pw-pw");

        assertTrue(hasher.verify("pw-pw-pw-pw", hash));
        assertTrue(hasher.needsRehash(hash));
    }

    @Test
    void importedCostsAreFloorsDuringAutomaticUpgrades() {
        String stronger = new PasswordHasher(32768, 3, 2).hash("sample");
        assertFalse(hasher.needsRehash(stronger));
        String mixed = new PasswordHasher(32768, 1, 2).hash("sample");
        assertTrue(hasher.needsRehash(mixed));
        String upgrade = hasher.upgradedHash("sample", mixed);
        assertTrue(upgrade.startsWith("$argon2id$v=19$m=32768,t=2,p=2$"));
        assertTrue(hasher.verify("sample", upgrade));
        assertFalse(hasher.needsRehash(upgrade));
    }

    @Test
    void usesAFreshSaltEveryTime() {
        assertFalse(hasher.hash("same password").equals(hasher.hash("same password")));
    }
}
