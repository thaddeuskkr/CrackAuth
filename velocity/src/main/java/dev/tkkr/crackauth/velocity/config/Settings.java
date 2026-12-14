package dev.tkkr.crackauth.velocity.config;

import java.time.Duration;
import java.util.List;
import java.util.Set;

/** CrackAuth's validated configuration. */
public record Settings(
        Set<String> hostnames,
        String server,
        boolean authenticateUnregistered,
        Renames renames,
        Database database,
        Join join,
        Web web,
        PasswordPolicy passwordPolicy,
        Hashing hashing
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

    /** Whether {@code host}, as Velocity reports the virtual host, is one of the cracked hostnames. */
    public boolean crackedHost(String host) {
        return host != null && hostnames.contains(SettingsLoader.normalizeHost(host));
    }
}
