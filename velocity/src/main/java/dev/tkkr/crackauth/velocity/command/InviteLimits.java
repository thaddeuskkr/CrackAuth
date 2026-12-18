package dev.tkkr.crackauth.velocity.command;

import dev.tkkr.crackauth.velocity.config.Durations;
import dev.tkkr.crackauth.common.Usernames;
import dev.tkkr.crackauth.velocity.storage.Invite;

import java.time.DateTimeException;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.Locale;

/** Parses the uses and expiry an administrator gives {@code /crackauth invite}. */
final class InviteLimits {
    static final int MAX_USES = 1_000_000;
    private static final Duration MAX_LIFETIME = Duration.ofDays(3660);

    private InviteLimits() {
    }

    record Spec(String expiry, Invite.Options options) {}

    static Spec parse(String input) {
        String[] parts = input.strip().split("\\s+--");
        String name = null;
        String description = null;
        Integer limit = null;
        for (int i = 1; i < parts.length; i++) {
            String[] option = parts[i].split("\\s+", 2);
            if (option.length != 2) throw new IllegalArgumentException("Give a value for each invite option.");
            String value = option[1].strip();
            switch (option[0]) {
                case "name" -> {
                    if (name != null || !Usernames.valid(value)) throw new IllegalArgumentException("Give one valid Minecraft name.");
                    name = value;
                }
                case "network" -> {
                    if (limit != null) throw new IllegalArgumentException("Give only one network limit.");
                    limit = uses(value);
                    if (limit == null) throw new IllegalArgumentException("Give a numeric network limit.");
                }
                case "description" -> {
                    if (description != null || value.isBlank() || value.length() > 128 || value.chars().anyMatch(Character::isISOControl)) {
                        throw new IllegalArgumentException("Give one description of up to 128 characters.");
                    }
                    description = value;
                }
                default -> throw new IllegalArgumentException("Use --name, --network or --description after the expiry.");
            }
        }
        return new Spec(parts[0], new Invite.Options(name, description, limit));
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
        var duration = Durations.parse(value, MAX_LIFETIME);
        if (duration.isPresent()) {
            expires = now.plus(duration.get());
        } else {
            try {
                if (value.length() == 10) {
                    expires = LocalDate.parse(value).plusDays(1).atStartOfDay(zone).toInstant();
                } else {
                    expires = LocalDateTime.parse(value.replace(' ', 'T')).atZone(zone).toInstant();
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
