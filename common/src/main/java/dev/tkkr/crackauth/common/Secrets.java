package dev.tkkr.crackauth.common;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

/** Loads the secret Velocity and the backends share for {@link AuthFrame}. */
public final class Secrets {
    /** The environment variable that holds the secret itself. */
    public static final String ENVIRONMENT = "CRACKAUTH_SECRET";
    /** The environment variable that names a file holding the secret, for deployments that mount secrets as files. */
    public static final String FILE_ENVIRONMENT = "CRACKAUTH_SECRET_FILE";

    private Secrets() {
    }

    /**
     * Returns the secret from {@code CRACKAUTH_SECRET}, else from the file {@code CRACKAUTH_SECRET_FILE} names, else
     * from {@code fallbackFile} when it exists. Surrounding whitespace is ignored.
     *
     * @throws IllegalStateException when no secret is configured or it is shorter than
     *                               {@link AuthFrame#MIN_SECRET_BYTES}
     */
    public static byte[] load(Path fallbackFile) throws IOException {
        String value = System.getenv(ENVIRONMENT);
        String source = ENVIRONMENT;
        if (value == null || value.isBlank()) {
            String file = System.getenv(FILE_ENVIRONMENT);
            Path path = file == null || file.isBlank() ? fallbackFile : Path.of(file);
            source = path == null ? null : path.toString();
            value = path != null && Files.isRegularFile(path) ? Files.readString(path, StandardCharsets.UTF_8) : null;
        }
        if (value == null || value.isBlank()) {
            throw new IllegalStateException("No CrackAuth secret is configured. Set " + ENVIRONMENT + " or "
                    + FILE_ENVIRONMENT + (fallbackFile == null ? "" : ", or create " + fallbackFile) + ".");
        }
        return parse(value, source);
    }

    /** An optional, explicitly provisioned second verification key for a rolling rotation. */
    public static AuthFrame rotationKey(Path file) throws IOException {
        if (Files.notExists(file)) {
            return null;
        }
        return new AuthFrame(parse(Files.readString(file, StandardCharsets.UTF_8), file.toString()));
    }

    private static byte[] parse(String value, String source) {
        byte[] secret = value.strip().getBytes(StandardCharsets.UTF_8);
        if (secret.length < AuthFrame.MIN_SECRET_BYTES) {
            throw new IllegalStateException("The CrackAuth secret from " + source + " is shorter than "
                    + AuthFrame.MIN_SECRET_BYTES + " bytes.");
        }
        return secret;
    }
}
