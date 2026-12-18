package dev.tkkr.crackauth.velocity.config;

import dev.tkkr.crackauth.velocity.security.AddressPrefix;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** CrackAuth's validated configuration. */
public record Settings(
        /** The cracked hostnames, normalized and in the order configured, each with the servers it sends players to. */
        Map<String, List<String>> forcedHosts,
        /** The servers cracked players may play on, as named in velocity.toml, in the order configured. */
        List<String> servers,
        /** Servers without the mod, such as PicoLimbo, where cracked players may only wait. */
        List<String> limboServers,
        boolean authenticateUnregistered,
        Renames renames,
        Database database,
        Join join,
        Web web,
        PasswordPolicy passwordPolicy,
        Hashing hashing,
        Duration auditRetention
) {
    /** When players may change their account's name on the website. Administrators always can. */
    public enum Renames {
        NEVER,
        /** Only once a Minecraft account has taken the name, so the account can't join under it any more. */
        WHEN_TAKEN,
        ALWAYS
    }

    public record Database(String url, String username, String password, int poolSize, String tablePrefix) {
    }

    public record Join(
            boolean requireWebGrant,
            Duration grantLifetime,
            int ipv4Prefix,
            int ipv6Prefix,
            Set<LoginMethod> loginMethods,
            boolean approvalSameNetwork,
            Duration loginTimeout,
            int maxAttempts,
            int lockoutFailures,
            Duration lockoutDuration,
            int attemptsPerMinute,
            boolean replaceUnauthenticated,
            /** How long a login in game lets later joins from the same network skip it; zero for never. */
            Duration rememberLogin
    ) {
        public AddressPrefix prefix() {
            return new AddressPrefix(ipv4Prefix, ipv6Prefix);
        }

        /** Whether players have to do anything in game before they can play. */
        public boolean requireLogin() {
            return !loginMethods.isEmpty();
        }

        /** Whether a login in game lets later joins from the same network skip it for a while. */
        public boolean remembersLogins() {
            return requireLogin() && !rememberLogin.isZero();
        }

        public boolean allows(LoginMethod method) {
            return loginMethods.contains(method);
        }
    }

    /** Ways a player who has joined can prove who they are. */
    public enum LoginMethod {
        /** {@code /login <password>} in game. */
        PASSWORD,
        /** Approving the connection on the website, with a code or a link from the game. */
        BROWSER
    }

    public record Web(
            boolean enabled,
            String bind,
            int port,
            String publicUrl,
            /** Addresses and CIDR ranges allowed to set clientAddressHeader: the reverse proxy. */
            List<dev.tkkr.crackauth.velocity.security.AddressRange> trustedProxies,
            /** The header the reverse proxy puts the visitor's address in, such as X-Forwarded-For. */
            String clientAddressHeader,
            int requestsPerMinute,
            String accentColor,
            Duration rememberFor,
            Duration sessionFor
    ) {
        public boolean secure() {
            return publicUrl.startsWith("https://");
        }
    }

    public record Hashing(int memoryKib, int iterations, int parallelism) {
    }

    /** The cracked hostnames, in the order configured. */
    public Set<String> hostnames() {
        return forcedHosts.keySet();
    }

    /** Whether {@code host}, as Velocity reports the virtual host, is one of the cracked hostnames. */
    public boolean crackedHost(String host) {
        return host != null && forcedHosts.containsKey(SettingsLoader.normalizeHost(host));
    }

    /** Whether cracked players may play on the server with this name from velocity.toml. */
    public boolean crackedServer(String name) {
        return servers.stream().anyMatch(server -> server.equalsIgnoreCase(name));
    }

    /** Whether the server with this name from velocity.toml is one of the limbo servers. */
    public boolean limboServer(String name) {
        return limboServers.stream().anyMatch(server -> server.equalsIgnoreCase(name));
    }

    /** {@link #serverOrder}, then the limbo servers: everywhere a player is sent when they join or are kicked. */
    public List<String> fallbackOrder(String host) {
        List<String> order = new ArrayList<>(serverOrder(host));
        order.addAll(limboServers);
        return List.copyOf(order);
    }

    /**
     * The servers a cracked player who connected through {@code host} is sent to, in the order to try them: the
     * hostname's forced-hosts entry, then the rest of {@code servers}. An unknown hostname gets {@code servers}.
     */
    public List<String> serverOrder(String host) {
        List<String> order = new ArrayList<>(host == null ? List.of()
                : forcedHosts.getOrDefault(SettingsLoader.normalizeHost(host), List.of()));
        for (String server : servers) {
            if (!order.contains(server)) {
                order.add(server);
            }
        }
        return List.copyOf(order);
    }
}
