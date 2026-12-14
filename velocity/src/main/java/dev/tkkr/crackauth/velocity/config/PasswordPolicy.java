package dev.tkkr.crackauth.velocity.config;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/** What a new password must look like. Set in config.yml's password-policy section; applies to new passwords only. */
public record PasswordPolicy(
        int minLength,
        int maxLength,
        boolean requireLowercase,
        boolean requireUppercase,
        boolean requireDigit,
        boolean requireSymbol,
        boolean forbidUsername
) {
    /** One requirement, as the website lists it. */
    public record Rule(String id, String description) {
    }

    private static final String LOWER = "abcdefghijkmnpqrstuvwxyz";
    private static final String UPPER = "ACDEFGHJKLMNPQRSTUVWXYZ";
    private static final String DIGITS = "23456789";
    private static final String SYMBOLS = "!#$%&*+-=?@^_";

    public List<Rule> rules() {
        List<Rule> rules = new ArrayList<>();
        rules.add(new Rule("length", minLength == maxLength ? "Exactly " + minLength + " characters"
                : minLength + " to " + maxLength + " characters"));
        if (requireLowercase) {
            rules.add(new Rule("lowercase", "A lowercase letter"));
        }
        if (requireUppercase) {
            rules.add(new Rule("uppercase", "An uppercase letter"));
        }
        if (requireDigit) {
            rules.add(new Rule("digit", "A digit"));
        }
        if (requireSymbol) {
            rules.add(new Rule("symbol", "A symbol, such as ! or #"));
        }
        if (forbidUsername) {
            rules.add(new Rule("username", "Doesn't contain your Minecraft name"));
        }
        return rules;
    }

    /** The descriptions of the rules {@code password} breaks for {@code username}; empty when it is acceptable. */
    public List<String> problems(String username, String password) {
        List<String> problems = new ArrayList<>();
        if (password == null) {
            password = "";
        }
        int length = password.codePointCount(0, password.length());
        for (Rule rule : rules()) {
            boolean met = switch (rule.id()) {
                case "length" -> length >= minLength && length <= maxLength;
                case "lowercase" -> password.codePoints().anyMatch(Character::isLowerCase);
                case "uppercase" -> password.codePoints().anyMatch(Character::isUpperCase);
                case "digit" -> password.codePoints().anyMatch(Character::isDigit);
                case "symbol" -> password.codePoints().anyMatch(c -> !Character.isLetterOrDigit(c)
                        && !Character.isWhitespace(c));
                case "username" -> username == null || username.isEmpty()
                        || !password.toLowerCase(Locale.ROOT).contains(username.toLowerCase(Locale.ROOT));
                default -> true;
            };
            if (!met) {
                problems.add(rule.description());
            }
        }
        return problems;
    }

    /** A random password that meets the policy, for administrators resetting one. */
    public String generate(SecureRandom random) {
        int length = Math.max(Math.min(Math.max(minLength, 16), maxLength), minLength);
        List<Character> characters = new ArrayList<>();
        String all = LOWER + UPPER + DIGITS + (requireSymbol ? SYMBOLS : "");
        if (requireLowercase) {
            characters.add(LOWER.charAt(random.nextInt(LOWER.length())));
        }
        if (requireUppercase) {
            characters.add(UPPER.charAt(random.nextInt(UPPER.length())));
        }
        if (requireDigit) {
            characters.add(DIGITS.charAt(random.nextInt(DIGITS.length())));
        }
        if (requireSymbol) {
            characters.add(SYMBOLS.charAt(random.nextInt(SYMBOLS.length())));
        }
        while (characters.size() < length) {
            characters.add(all.charAt(random.nextInt(all.length())));
        }
        java.util.Collections.shuffle(characters, random);
        StringBuilder password = new StringBuilder(length);
        characters.forEach(password::append);
        return password.toString();
    }
}
