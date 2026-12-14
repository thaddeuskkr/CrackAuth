package dev.tkkr.crackauth.common;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.UUID;
import java.util.regex.Pattern;

/** Minecraft username rules and the identity an offline-mode name maps to. */
public final class Usernames {
    /** The names Minecraft accepts for a profile: 3 to 16 letters, digits, and underscores. */
    private static final Pattern VALID = Pattern.compile("[A-Za-z0-9_]{3,16}");

    private Usernames() {
    }

    public static boolean valid(String name) {
        return name != null && VALID.matcher(name).matches();
    }

    /** The case-insensitive key a name is stored and looked up under. Minecraft treats names without regard to case. */
    public static String key(String name) {
        return name.toLowerCase(Locale.ROOT);
    }

    /**
     * The UUID Velocity and vanilla servers give an offline-mode player: a version 3 UUID of
     * {@code "OfflinePlayer:" + name}. It depends on the exact case of the name.
     */
    public static UUID offlineId(String name) {
        return UUID.nameUUIDFromBytes(("OfflinePlayer:" + name).getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Whether a UUID is an offline-mode identity. Mojang accounts have random version 4 UUIDs; offline-mode
     * identities are name-based version 3 UUIDs.
     */
    public static boolean isOfflineId(UUID id) {
        return id != null && id.version() == 3;
    }
}
