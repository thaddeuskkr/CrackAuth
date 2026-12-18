package dev.tkkr.crackauth.velocity.security;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;
import java.util.regex.Pattern;

/**
 * Invite and password reset tokens: 256 random bits from {@link SecureRandom}, written as 43 URL-safe base64 characters. They can't be
 * guessed or enumerated, and only a SHA-256 hash of each is stored, so the database holds no usable token.
 */
public final class InviteTokens {
    private static final int BYTES = 32;
    private static final Pattern FORMAT = Pattern.compile("[A-Za-z0-9_-]{43}");
    private static final SecureRandom RANDOM = new SecureRandom();

    private InviteTokens() {
    }

    public static String generate() {
        byte[] bytes = new byte[BYTES];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    /** Whether {@code token} has the shape of a token, checked before touching the database. */
    public static boolean wellFormed(String token) {
        return token != null && FORMAT.matcher(token).matches();
    }

    public static String hash(String token) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(token.getBytes(StandardCharsets.US_ASCII)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is unavailable", e);
        }
    }

    /**
     * The link to share. The token is in the fragment, after {@code #}: browsers never send a fragment to the server,
     * so it stays out of reverse-proxy access logs and Referer headers.
     */
    public static String link(String publicUrl, String token) {
        return publicUrl + "/invite#" + token;
    }
}
