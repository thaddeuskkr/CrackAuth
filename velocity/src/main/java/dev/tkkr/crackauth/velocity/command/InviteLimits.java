package dev.tkkr.crackauth.velocity.command;

import java.time.DateTimeException;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Parses the uses and expiry an administrator gives {@code /crackauth invite}. */
final class InviteLimits {
    static final int MAX_USES = 1_000_000;
    private static final Duration MAX_LIFETIME = Duration.ofDays(3660);
    private static final Pattern DURATION = Pattern.compile("(?:\\d+[mhdw])+");
    private static final Pattern PART = Pattern.compile("(\\d+)([mhdw])");
    private static final DateTimeFormatter DATE_TIME = DateTimeFormatter.ofPattern("uuuu-MM-dd[ ]['T']HH:mm[:ss]",
            Locale.ROOT);

    private InviteLimits() {
    }

    /** Parses a use count, or {@code unlimited} for none, returned as null. */
    static Integer uses(String text) {
        String value = text.strip().toLowerCase(Locale.ROOT);
        if (value.equals("unlimited")) {
            return null;
        }
        try {
            int uses = Integer.parseInt(value);
            if (uses >= 1 && uses <= MAX_USES) {
                return uses;
            }
        } catch (NumberFormatException ignored) {
            // Fall through to the error.
        }
        throw new IllegalArgumentException("Uses must be a number from 1 to " + MAX_USES + ", or unlimited.");
    }

    /**
     * Parses when an invite expires, returned as epoch milliseconds, or null for {@code never}. Accepts a duration
     * from now such as {@code 30m}, {@code 12h}, {@code 7d}, {@code 2w} or {@code 1d12h}; a date such as
     * {@code 2026-12-31}, meaning the end of that day; or a date and time such as {@code 2026-12-31 18:00}. Dates and
     * times are in {@code zone}.
     */
    static Long expiry(String text, Instant now, ZoneId zone) {
        String value = text.strip().toLowerCase(Locale.ROOT);
        if (value.equals("never")) {
            return null;
        }
        Instant expires;
        if (DURATION.matcher(value).matches()) {
            Duration duration = Duration.ZERO;
            Matcher part = PART.matcher(value);
            while (part.find()) {
                long amount;
                try {
                    amount = Long.parseLong(part.group(1));
                } catch (NumberFormatException e) {
                    throw new IllegalArgumentException("That duration is too long.");
                }
                if (amount > MAX_LIFETIME.toMinutes()) {
                    throw new IllegalArgumentException("That duration is too long.");
                }
                duration = duration.plus(switch (part.group(2)) {
                    case "m" -> Duration.ofMinutes(amount);
                    case "h" -> Duration.ofHours(amount);
                    case "d" -> Duration.ofDays(amount);
                    default -> Duration.ofDays(amount * 7);
                });
            }
            if (duration.isZero()) {
                throw new IllegalArgumentException("The duration must be longer than nothing.");
            }
            expires = now.plus(duration);
        } else {
            try {
                if (value.length() == 10) {
                    expires = LocalDate.parse(value).plusDays(1).atStartOfDay(zone).toInstant();
                } else {
                    expires = LocalDateTime.parse(value.toUpperCase(Locale.ROOT), DATE_TIME).atZone(zone).toInstant();
                }
            } catch (DateTimeException e) {
                throw new IllegalArgumentException("Give the expiry as a duration (30m, 12h, 7d, 2w), a date "
                        + "(2026-12-31), a date and time (2026-12-31 18:00), or never.");
            }
        }
        if (!expires.isAfter(now)) {
            throw new IllegalArgumentException("That time has already passed.");
        }
        if (Duration.between(now, expires).compareTo(MAX_LIFETIME) > 0) {
            throw new IllegalArgumentException("Invites can last at most ten years; use never for no limit.");
        }
        return expires.toEpochMilli();
    }
}
