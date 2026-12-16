package dev.tkkr.crackauth.common;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Objects;
import java.util.UUID;

/**
 * The message Velocity sends a backend to say a player has proven who they are. It is bound to one player, valid for
 * a short time, carries a random nonce so the backend can refuse a replay, and is authenticated with HMAC-SHA256 under
 * a secret only Velocity and the backends know.
 *
 * <p>Layout: version (1 byte), type (1 byte), player UUID (16 bytes), issue time in epoch milliseconds (8 bytes),
 * nonce (16 bytes), then the HMAC (32 bytes) of everything before it, prefixed with {@link #CHANNEL} and a zero byte so
 * a MAC made for another purpose under the same key can never verify here.
 */
public final class AuthFrame {
    /** The plugin message channel frames travel on. Velocity drops any message on it that a client sends. */
    public static final String CHANNEL = "crackauth:auth";
    public static final byte HELLO = 1;
    public static final byte ACK = 2;

    /** The shortest secret accepted, in bytes. */
    public static final int MIN_SECRET_BYTES = 32;
    /** How far a frame's issue time may be from the receiver's clock. */
    public static final Duration MAX_AGE = Duration.ofSeconds(30);

    public static final int VERSION = 1;
    static final int NONCE_BYTES = 16;
    static final int MAC_BYTES = 32;
    static final int BODY_BYTES = 1 + 1 + 16 + 8 + NONCE_BYTES;
    public static final int FRAME_BYTES = BODY_BYTES + MAC_BYTES;

    private static final byte[] DOMAIN = (CHANNEL + "\0").getBytes(StandardCharsets.US_ASCII);
    private static final SecureRandom RANDOM = new SecureRandom();

    /** What a frame tells the backend. */
    public enum Type {
        /** The player passed every check Velocity requires; the backend may let them play. */
        AUTHENTICATED(1);

        private final int code;

        Type(int code) {
            this.code = code;
        }

        static Type of(int code) {
            for (Type type : values()) {
                if (type.code == code) {
                    return type;
                }
            }
            return null;
        }
    }

    /** A frame that verified. The nonce is returned so the receiver can remember it and refuse a replay. */
    public record Verified(Type type, UUID player, long issuedAt, String nonce) {
    }

    /** Why a frame was refused. */
    public enum Refusal {
        MALFORMED, BAD_MAC, WRONG_PLAYER, EXPIRED
    }

    /** The result of {@link #verify}: exactly one of its fields is set. */
    public record Result(Verified frame, Refusal refusal) {
        static Result refused(Refusal refusal) {
            return new Result(null, refusal);
        }
    }

    private final byte[] key;

    public AuthFrame(byte[] secret) {
        Objects.requireNonNull(secret, "secret");
        if (secret.length < MIN_SECRET_BYTES) {
            throw new IllegalArgumentException("The CrackAuth secret must be at least " + MIN_SECRET_BYTES + " bytes");
        }
        this.key = secret.clone();
    }

    public byte[] encode(Type type, UUID player, long issuedAt) {
        byte[] nonce = new byte[NONCE_BYTES];
        RANDOM.nextBytes(nonce);
        return encode(type, player, issuedAt, nonce);
    }

    byte[] encode(Type type, UUID player, long issuedAt, byte[] nonce) {
        ByteBuffer buffer = ByteBuffer.allocate(FRAME_BYTES);
        buffer.put((byte) VERSION).put((byte) type.code)
                .putLong(player.getMostSignificantBits()).putLong(player.getLeastSignificantBits())
                .putLong(issuedAt).put(nonce);
        buffer.put(mac(buffer.array(), BODY_BYTES));
        return buffer.array();
    }

    /**
     * Checks a frame received over {@code expectedPlayer}'s connection at time {@code now}. The receiver must also
     * refuse a nonce it has already accepted within {@link #MAX_AGE}.
     */
    public Result verify(byte[] frame, UUID expectedPlayer, long now) {
        if (frame == null || frame.length != FRAME_BYTES || frame[0] != VERSION) {
            return Result.refused(Refusal.MALFORMED);
        }
        byte[] expected = mac(frame, BODY_BYTES);
        if (!MessageDigest.isEqual(expected, Arrays.copyOfRange(frame, BODY_BYTES, FRAME_BYTES))) {
            return Result.refused(Refusal.BAD_MAC);
        }
        ByteBuffer buffer = ByteBuffer.wrap(frame, 1, BODY_BYTES - 1);
        Type type = Type.of(buffer.get());
        if (type == null) {
            return Result.refused(Refusal.MALFORMED);
        }
        UUID player = new UUID(buffer.getLong(), buffer.getLong());
        long issuedAt = buffer.getLong();
        byte[] nonce = new byte[NONCE_BYTES];
        buffer.get(nonce);
        if (!player.equals(expectedPlayer)) {
            return Result.refused(Refusal.WRONG_PLAYER);
        }
        if (Math.abs(now - issuedAt) > MAX_AGE.toMillis()) {
            return Result.refused(Refusal.EXPIRED);
        }
        return new Result(new Verified(type, player, issuedAt, HexFormat.of().formatHex(nonce)), null);
    }

    private byte[] mac(byte[] data, int length) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            mac.update(DOMAIN);
            mac.update(data, 0, length);
            return mac.doFinal();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA256 is unavailable", e);
        }
    }
}
