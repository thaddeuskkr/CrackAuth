package dev.tkkr.crackauth.velocity.security;

import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.generators.OpenBSDBCrypt;
import org.bouncycastle.crypto.params.Argon2Parameters;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

/**
 * Hashes passwords with Argon2id and stores them in the PHC string format
 * ({@code $argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>}), the format PHP's {@code password_hash}, Node's argon2 and
 * Python's argon2-cffi read and write, so a sign-up site in any of them can share the accounts table.
 *
 * <p>Verification also accepts argon2i and argon2d PHC strings and bcrypt ({@code $2a$}, {@code $2b$}, {@code $2y$}),
 * so hashes from an existing site keep working; {@link #needsRehash} tells the caller to replace them after a
 * successful login.
 */
public final class PasswordHasher {
    private static final int SALT_BYTES = 16;
    private static final int HASH_BYTES = 32;
    /** Upper bounds on parameters read from a stored hash, so a tampered row cannot exhaust memory or CPU. */
    private static final int MAX_MEMORY_KIB = 1024 * 1024;
    private static final int MAX_ITERATIONS = 64;
    private static final int MAX_PARALLELISM = 16;
    private static final Base64.Encoder ENCODER = Base64.getEncoder().withoutPadding();
    private static final Base64.Decoder DECODER = Base64.getDecoder();

    private final SecureRandom random = new SecureRandom();
    private final int memoryKib;
    private final int iterations;
    private final int parallelism;
    /** A hash of a random password, verified when no account exists so a miss takes as long as a wrong password. */
    private final String decoy;

    public PasswordHasher(int memoryKib, int iterations, int parallelism) {
        this.memoryKib = memoryKib;
        this.iterations = iterations;
        this.parallelism = parallelism;
        byte[] password = new byte[24];
        random.nextBytes(password);
        this.decoy = hash(Base64.getEncoder().encodeToString(password));
    }

    public String hash(String password) {
        return hash(password, memoryKib, iterations, parallelism);
    }

    /** Preserve higher imported costs when a different parameter or the algorithm needs upgrading. */
    public String upgradedHash(String password, String stored) {
        Phc old = Phc.parse(stored);
        return old == null ? hash(password) : hash(password, Math.max(memoryKib, old.memoryKib),
                Math.max(iterations, old.iterations), Math.max(parallelism, old.parallelism));
    }

    private String hash(String password, int memoryKib, int iterations, int parallelism) {
        byte[] salt = new byte[SALT_BYTES];
        random.nextBytes(salt);
        byte[] hash = argon2(Argon2Parameters.ARGON2_id, Argon2Parameters.ARGON2_VERSION_13, memoryKib, iterations,
                parallelism, salt, password.getBytes(StandardCharsets.UTF_8), HASH_BYTES);
        return "$argon2id$v=19$m=" + memoryKib + ",t=" + iterations + ",p=" + parallelism + "$"
                + ENCODER.encodeToString(salt) + "$" + ENCODER.encodeToString(hash);
    }

    /** Whether {@code password} matches {@code stored}. A malformed or unsupported stored hash never matches. */
    public boolean verify(String password, String stored) {
        if (stored == null) {
            return false;
        }
        if (stored.startsWith("$2a$") || stored.startsWith("$2b$") || stored.startsWith("$2y$")) {
            return verifyBcrypt(password, stored);
        }
        Phc phc = Phc.parse(stored);
        if (phc == null) {
            return false;
        }
        byte[] actual = argon2(phc.type, phc.version, phc.memoryKib, phc.iterations, phc.parallelism, phc.salt,
                password.getBytes(StandardCharsets.UTF_8), phc.hash.length);
        return MessageDigest.isEqual(actual, phc.hash);
    }

    /** Spends the time of one verification without an account, so failures don't reveal which names exist. */
    public void verifyDecoy(String password) {
        verify(password, decoy);
    }

    /** Whether {@code stored} should be replaced with a fresh hash using the current parameters. */
    public boolean needsRehash(String stored) {
        Phc phc = Phc.parse(stored);
        return phc == null || phc.type != Argon2Parameters.ARGON2_id || phc.version != Argon2Parameters.ARGON2_VERSION_13
                || phc.memoryKib < memoryKib || phc.iterations < iterations || phc.parallelism < parallelism
                || phc.salt.length < SALT_BYTES || phc.hash.length < HASH_BYTES;
    }

    private static boolean verifyBcrypt(String password, String stored) {
        // bcrypt only reads the first 72 bytes; longer passwords are refused rather than silently truncated.
        byte[] bytes = password.getBytes(StandardCharsets.UTF_8);
        if (bytes.length > 72) {
            return false;
        }
        // BouncyCastle accepts $2a$, $2b$ and $2y$, which differ only in historical bug fixes for non-ASCII input.
        try {
            return OpenBSDBCrypt.checkPassword(stored, bytes);
        } catch (RuntimeException e) {
            return false;
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    private static byte[] argon2(int type, int version, int memoryKib, int iterations, int parallelism, byte[] salt,
                                 byte[] password, int length) {
        Argon2Parameters parameters = new Argon2Parameters.Builder(type)
                .withVersion(version)
                .withMemoryAsKB(memoryKib)
                .withIterations(iterations)
                .withParallelism(parallelism)
                .withSalt(salt)
                .build();
        Argon2BytesGenerator generator = new Argon2BytesGenerator();
        generator.init(parameters);
        byte[] out = new byte[length];
        generator.generateBytes(password, out);
        Arrays.fill(password, (byte) 0);
        return out;
    }

    /** A parsed PHC Argon2 string. */
    private record Phc(int type, int version, int memoryKib, int iterations, int parallelism, byte[] salt,
                       byte[] hash) {
        static Phc parse(String value) {
            if (value == null) {
                return null;
            }
            // $argon2id$v=19$m=19456,t=2,p=1$salt$hash; the version field is optional and means 0x10 when absent.
            String[] parts = value.split("\\$", -1);
            if (parts.length != 6 && parts.length != 5 || !parts[0].isEmpty()) {
                return null;
            }
            int type = switch (parts[1]) {
                case "argon2id" -> Argon2Parameters.ARGON2_id;
                case "argon2i" -> Argon2Parameters.ARGON2_i;
                case "argon2d" -> Argon2Parameters.ARGON2_d;
                default -> -1;
            };
            if (type < 0) {
                return null;
            }
            int index = 2;
            int version = Argon2Parameters.ARGON2_VERSION_10;
            if (parts.length == 6) {
                if (!parts[2].equals("v=19") && !parts[2].equals("v=16")) {
                    return null;
                }
                version = parts[2].equals("v=19") ? Argon2Parameters.ARGON2_VERSION_13
                        : Argon2Parameters.ARGON2_VERSION_10;
                index = 3;
            }
            int memory = -1;
            int time = -1;
            int lanes = -1;
            for (String parameter : parts[index].split(",")) {
                String[] pair = parameter.split("=", 2);
                if (pair.length != 2 || !pair[1].matches("[0-9]{1,9}")) {
                    return null;
                }
                int number = Integer.parseInt(pair[1]);
                switch (pair[0]) {
                    case "m" -> memory = number;
                    case "t" -> time = number;
                    case "p" -> lanes = number;
                    default -> {
                        return null;
                    }
                }
            }
            if (lanes < 1 || lanes > MAX_PARALLELISM || time < 1 || time > MAX_ITERATIONS
                    || memory < 8 * lanes || memory > MAX_MEMORY_KIB) {
                return null;
            }
            try {
                byte[] salt = DECODER.decode(parts[index + 1]);
                byte[] hash = DECODER.decode(parts[index + 2]);
                if (salt.length < 8 || hash.length < 16 || hash.length > 128) {
                    return null;
                }
                return new Phc(type, version, memory, time, lanes, salt, hash);
            } catch (IllegalArgumentException e) {
                return null;
            }
        }
    }
}
