package dev.tkkr.crackauth.velocity.config;

import java.time.Duration;
import java.util.Optional;
import java.util.regex.Pattern;

/** Compact durations shared by config values and invite commands, for example 1d12h. */
public final class Durations {
    private static final Pattern PART = Pattern.compile("(\\d+)([mhdw])");

    private Durations() {}

    /** An empty result means this isn't a duration (it could be a calendar date). */
    public static Optional<Duration> parse(String text, Duration maximum) {
        var part = PART.matcher(text);
        Duration total = Duration.ZERO;
        while (part.regionStart() < text.length()) {
            if (!part.lookingAt()) {
                return Optional.empty();
            }
            long amount;
            try {
                amount = Long.parseLong(part.group(1));
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("That duration is too long.");
            }
            if (amount > maximum.toMinutes()) {
                throw new IllegalArgumentException("That duration is too long.");
            }
            total = total.plus(switch (part.group(2)) {
                case "m" -> Duration.ofMinutes(amount);
                case "h" -> Duration.ofHours(amount);
                case "d" -> Duration.ofDays(amount);
                default -> Duration.ofDays(amount * 7);
            });
            if (total.compareTo(maximum) > 0) {
                throw new IllegalArgumentException("That duration is too long.");
            }
            part.region(part.end(), text.length());
        }
        return text.isEmpty() ? Optional.empty() : Optional.of(total);
    }
}
