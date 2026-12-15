package dev.tkkr.crackauth.velocity.config;

import dev.tkkr.crackauth.velocity.security.AddressRange;

import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;

/** Validates {@code config.yml}, filling missing keys with defaults and refusing unsafe combinations. */
public final class SettingsLoader {
    /** The environment variable that overrides {@code database.password}. */
    public static final String DATABASE_PASSWORD_ENVIRONMENT = "CRACKAUTH_DB_PASSWORD";

    private SettingsLoader() {
    }

    public static Settings parse(Map<String, Object> root, Function<String, String> environment) {
        Section config = new Section(root, "");
        if (config.values().containsKey("hostnames")) {
            throw new IllegalArgumentException("hostnames was replaced by forced-hosts, which maps each hostname to "
                    + "the servers it sends players to; remove hostnames");
        }
        if (config.values().containsKey("server")) {
            throw new IllegalArgumentException("server was replaced by servers, a list of the servers cracked "
                    + "players may play on; remove server");
        }
        List<String> servers = new ArrayList<>();
        for (String entry : config.strings("servers")) {
            String server = entry.strip();
            if (server.isEmpty()) {
                throw new IllegalArgumentException("servers cannot contain blank entries");
            }
            if (servers.stream().anyMatch(server::equalsIgnoreCase)) {
                throw new IllegalArgumentException("servers lists " + server + " twice");
            }
            servers.add(server);
        }
        if (servers.isEmpty()) {
            throw new IllegalArgumentException("servers must name at least one server from velocity.toml");
        }
        List<String> limboServers = new ArrayList<>();
        for (String entry : config.strings("limbo-servers")) {
            String server = entry.strip();
            if (server.isEmpty()) {
                throw new IllegalArgumentException("limbo-servers cannot contain blank entries");
            }
            if (servers.stream().anyMatch(server::equalsIgnoreCase)) {
                throw new IllegalArgumentException(server + " can't be in both servers and limbo-servers: a limbo "
                        + "server doesn't run the CrackAuth mod");
            }
            if (limboServers.stream().anyMatch(server::equalsIgnoreCase)) {
                throw new IllegalArgumentException("limbo-servers lists " + server + " twice");
            }
            limboServers.add(server);
        }
        Map<String, List<String>> forcedHosts = new LinkedHashMap<>();
        Section forced = config.section("forced-hosts");
        for (String key : forced.values().keySet()) {
            String host = normalizeHost(key);
            if (host.isEmpty()) {
                throw new IllegalArgumentException("forced-hosts cannot contain blank hostnames");
            }
            if (forcedHosts.containsKey(host)) {
                throw new IllegalArgumentException("forced-hosts lists " + host + " twice");
            }
            List<String> targets = new ArrayList<>();
            for (String entry : forced.strings(key)) {
                String server = servers.stream().filter(entry.strip()::equalsIgnoreCase).findFirst()
                        .orElseThrow(() -> new IllegalArgumentException("forced-hosts." + key + " lists "
                                + entry.strip() + ", which isn't in servers"
                                + (limboServers.stream().anyMatch(entry.strip()::equalsIgnoreCase)
                                ? " (forced-hosts can't name a limbo server)" : "")));
                if (!targets.contains(server)) {
                    targets.add(server);
                }
            }
            if (targets.isEmpty()) {
                throw new IllegalArgumentException("forced-hosts." + key + " must list at least one server");
            }
            forcedHosts.put(host, List.copyOf(targets));
        }
        if (forcedHosts.isEmpty()) {
            throw new IllegalArgumentException("forced-hosts must list at least one hostname");
        }
        String unregistered = config.string("unregistered-names", "deny").strip().toLowerCase(Locale.ROOT);
        if (!unregistered.equals("deny") && !unregistered.equals("authenticate")) {
            throw new IllegalArgumentException("unregistered-names must be deny or authenticate");
        }
        Settings.Renames renames = switch (config.string("renames", "when-taken").strip().toLowerCase(Locale.ROOT)) {
            case "never" -> Settings.Renames.NEVER;
            case "when-taken" -> Settings.Renames.WHEN_TAKEN;
            case "always" -> Settings.Renames.ALWAYS;
            default -> throw new IllegalArgumentException("renames must be never, when-taken or always");
        };

        Section db = config.section("database");
        String password = environment.apply(DATABASE_PASSWORD_ENVIRONMENT);
        if (password == null || password.isEmpty()) {
            password = db.string("password", "");
        }
        String prefix = db.string("table-prefix", "crackauth_");
        if (!prefix.matches("[a-z0-9_]{0,32}")) {
            throw new IllegalArgumentException("database.table-prefix may only use a-z, 0-9 and _, up to 32 characters");
        }
        var database = new Settings.Database(db.string("url", "jdbc:mariadb://127.0.0.1:3306/crackauth"),
                db.string("username", "crackauth"), password, db.integer("pool-size", 4, 1, 64), prefix);

        Section joinSection = config.section("join");
        for (String removed : List.of("require-password", "refuse-premium-names", "premium-check-fail-closed")) {
            if (joinSection.values().containsKey(removed)) {
                throw new IllegalArgumentException("join." + removed + " was removed: " + switch (removed) {
                    case "require-password" -> "list how players log in under join.login-methods instead "
                            + "(an empty list means the web grant alone lets them play)";
                    default -> "names that belong to Minecraft accounts are always refused, and a failed check with "
                            + "Mojang always refuses the login";
                });
            }
        }
        Set<Settings.LoginMethod> methods = java.util.EnumSet.noneOf(Settings.LoginMethod.class);
        for (String method : joinSection.strings("login-methods", List.of("browser"))) {
            switch (method.strip().toLowerCase(Locale.ROOT)) {
                case "password" -> methods.add(Settings.LoginMethod.PASSWORD);
                case "browser" -> methods.add(Settings.LoginMethod.BROWSER);
                default -> throw new IllegalArgumentException("join.login-methods may only list password and browser, "
                        + "not " + method);
            }
        }
        var join = new Settings.Join(
                joinSection.bool("require-web-grant", false),
                Duration.ofMinutes(joinSection.integer("grant-minutes", 10, 1, 24 * 60)),
                joinSection.integer("ipv4-prefix", 32, 8, 32),
                joinSection.integer("ipv6-prefix", 64, 32, 128),
                Set.copyOf(methods),
                joinSection.bool("approval-same-network", false),
                Duration.ofSeconds(joinSection.integer("login-timeout-seconds", 120, 10, 3600)),
                joinSection.integer("max-attempts", 3, 1, 20),
                joinSection.integer("lockout-failures", 5, 1, 1000),
                Duration.ofMinutes(joinSection.integer("lockout-minutes", 15, 1, 7 * 24 * 60)),
                joinSection.integer("attempts-per-minute", 10, 1, 1000),
                joinSection.bool("replace-unauthenticated", true),
                joinSection.duration("remember-login", Duration.ZERO, Duration.ofDays(365)));
        if (!join.requireWebGrant() && !join.requireLogin()) {
            throw new IllegalArgumentException("join.require-web-grant can't be false while join.login-methods is "
                    + "empty: anyone who knows an account's name could join");
        }

        Section webSection = config.section("web");
        if (webSection.values().containsKey("title")) {
            throw new IllegalArgumentException("web.title was removed: the website no longer shows a site name");
        }
        if (webSection.values().containsKey("signup")) {
            throw new IllegalArgumentException("web.signup was removed: accounts are created through invite links "
                    + "from /crackauth invite, and password rules moved to password-policy");
        }
        Set<AddressRange> proxies = new LinkedHashSet<>();
        for (String address : webSection.strings("trusted-proxies", List.of("127.0.0.1", "::1"))) {
            try {
                proxies.add(AddressRange.parse(address));
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("web.trusted-proxies must list IP addresses or ranges such as "
                        + "173.245.48.0/20: " + e.getMessage());
            }
        }
        String addressHeader = webSection.string("client-address-header", "X-Forwarded-For").strip();
        if (!addressHeader.matches("[A-Za-z0-9-]{1,64}")) {
            throw new IllegalArgumentException("web.client-address-header must be a header name such as "
                    + "X-Forwarded-For, X-Real-IP, CF-Connecting-IP or Forwarded");
        }
        String publicUrl = webSection.string("public-url", "https://cracked.example.net").strip();
        while (publicUrl.endsWith("/")) {
            publicUrl = publicUrl.substring(0, publicUrl.length() - 1);
        }
        if (!publicUrl.startsWith("https://") && !publicUrl.startsWith("http://")) {
            throw new IllegalArgumentException("web.public-url must start with https://");
        }
        var web = new Settings.Web(
                webSection.bool("enabled", true),
                webSection.string("bind", "127.0.0.1").strip(),
                webSection.integer("port", 8765, 1, 65535),
                publicUrl,
                List.copyOf(proxies),
                addressHeader,
                webSection.integer("requests-per-minute", 10, 1, 10_000),
                color(webSection.string("accent-color", "#7c3aed"), "web.accent-color"),
                Duration.ofDays(webSection.section("sessions").integer("remember-days", 30, 1, 400)),
                Duration.ofHours(webSection.section("sessions").integer("hours", 12, 1, 24 * 30)));
        if (join.allows(Settings.LoginMethod.BROWSER) && !web.enabled()) {
            throw new IllegalArgumentException("join.login-methods lists browser, which needs the website: "
                    + "set web.enabled to true or remove browser");
        }
        if (join.requireWebGrant() && !web.enabled()) {
            throw new IllegalArgumentException("join.require-web-grant needs the website: set web.enabled to true");
        }

        Section policySection = config.section("password-policy");
        int minLength = policySection.integer("min-length", 10, 6, 128);
        var policy = new PasswordPolicy(
                minLength,
                policySection.integer("max-length", 128, minLength, 200),
                policySection.bool("require-lowercase", false),
                policySection.bool("require-uppercase", false),
                policySection.bool("require-digit", false),
                policySection.bool("require-symbol", false),
                policySection.bool("forbid-username", true));

        Section hashingSection = config.section("hashing");
        var hashing = new Settings.Hashing(
                hashingSection.integer("memory-kib", 19456, 8192, 1024 * 1024),
                hashingSection.integer("iterations", 2, 1, 20),
                hashingSection.integer("parallelism", 1, 1, 16));

        return new Settings(java.util.Collections.unmodifiableMap(forcedHosts), List.copyOf(servers),
                List.copyOf(limboServers),
                unregistered.equals("authenticate"), renames, database, join, web, policy, hashing);
    }

    private static String color(String value, String setting) {
        String text = value.strip();
        if (!text.matches("#[0-9A-Fa-f]{6}")) {
            throw new IllegalArgumentException(setting + " must be a colour like #7c3aed");
        }
        return text.toLowerCase(Locale.ROOT);
    }

    /** Lowercases a hostname and drops a trailing dot, the form CrackAuth compares hostnames in. */
    public static String normalizeHost(String host) {
        String normalized = host.strip().toLowerCase(Locale.ROOT);
        while (normalized.endsWith(".")) {
            normalized = normalized.substring(0, normalized.length() - 1);
        }
        return normalized;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> asMap(Object value, String path) {
        if (!(value instanceof Map<?, ?> map)) {
            throw new IllegalArgumentException(path + " must be a mapping");
        }
        Map<String, Object> result = new LinkedHashMap<>();
        map.forEach((key, entry) -> result.put(String.valueOf(key), entry));
        return result;
    }

    private record Section(Map<String, Object> values, String path) {
        Section section(String key) {
            Object value = values.get(key);
            return new Section(value == null ? Map.of() : asMap(value, name(key)), name(key) + ".");
        }

        String string(String key, String fallback) {
            Object value = values.get(key);
            return value == null ? fallback : value.toString();
        }

        boolean bool(String key, boolean fallback) {
            Object value = values.get(key);
            if (value == null) {
                return fallback;
            }
            if (value instanceof Boolean bool) {
                return bool;
            }
            throw new IllegalArgumentException(name(key) + " must be true or false");
        }

        int integer(String key, int fallback, int min, int max) {
            Object value = values.get(key);
            if (value == null) {
                return fallback;
            }
            if (!(value instanceof Number number) || number.doubleValue() != number.intValue()) {
                throw new IllegalArgumentException(name(key) + " must be a whole number");
            }
            int result = number.intValue();
            if (result < min || result > max) {
                throw new IllegalArgumentException(name(key) + " must be between " + min + " and " + max);
            }
            return result;
        }

        /**
         * A length of time such as {@code 12h}, {@code 1d}, {@code 7d} or {@code 2w} (m, h, d and w can be combined, as
         * in {@code 1d12h}), or {@code off}. YAML reads an unquoted off as false, so that means off too.
         */
        Duration duration(String key, Duration fallback, Duration max) {
            Object value = values.get(key);
            if (value == null) {
                return fallback;
            }
            String text = value instanceof Boolean bool && !bool ? "off" : value.toString().strip().toLowerCase(Locale.ROOT);
            if (text.equals("off") || text.equals("0")) {
                return Duration.ZERO;
            }
            if (!text.matches("(?:\\d{1,6}[mhdw])+")) {
                throw new IllegalArgumentException(name(key) + " must be off or a length of time such as 12h, 1d or 7d");
            }
            Duration total = Duration.ZERO;
            java.util.regex.Matcher part = java.util.regex.Pattern.compile("(\\d+)([mhdw])").matcher(text);
            while (part.find()) {
                long amount = Long.parseLong(part.group(1));
                total = total.plus(switch (part.group(2)) {
                    case "m" -> Duration.ofMinutes(amount);
                    case "h" -> Duration.ofHours(amount);
                    case "d" -> Duration.ofDays(amount);
                    default -> Duration.ofDays(amount * 7);
                });
            }
            if (total.isZero() || total.compareTo(max) > 0) {
                throw new IllegalArgumentException(name(key) + " must be off or between 1m and " + max.toDays() + "d");
            }
            return total;
        }

        List<String> strings(String key) {
            return strings(key, List.of());
        }

        List<String> strings(String key, List<String> fallback) {
            Object value = values.get(key);
            if (value == null) {
                return fallback;
            }
            if (!(value instanceof List<?> list)) {
                throw new IllegalArgumentException(name(key) + " must be a list");
            }
            return list.stream().map(entry -> {
                if (entry == null) {
                    throw new IllegalArgumentException(name(key) + " cannot contain empty entries");
                }
                return entry.toString();
            }).toList();
        }

        private String name(String key) {
            return path + key;
        }
    }
}
