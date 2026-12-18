package dev.tkkr.crackauth.velocity;

import com.velocitypowered.api.proxy.Player;
import dev.tkkr.crackauth.common.Usernames;
import dev.tkkr.crackauth.velocity.config.Settings;
import dev.tkkr.crackauth.velocity.security.AddressPrefix;
import dev.tkkr.crackauth.velocity.config.SettingsLoader;
import dev.tkkr.crackauth.velocity.mojang.PremiumNames;
import dev.tkkr.crackauth.velocity.security.InviteTokens;
import dev.tkkr.crackauth.velocity.storage.Account;
import dev.tkkr.crackauth.velocity.storage.AccountStore;
import dev.tkkr.crackauth.velocity.storage.SqlAccountStore;
import org.h2.jdbcx.JdbcDataSource;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Proxy;
import java.net.InetSocketAddress;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import java.util.function.Consumer;

public final class TestSupport {
    private TestSupport() {
    }

    public static Player player(String name, byte[] address) {
        return player(Usernames.offlineId(name), name, address, 1234);
    }

    public static Player player(UUID id, String name, byte[] address, int port) {
        var remote = new InetSocketAddress(AddressPrefix.fromBytes(address), port);
        return (Player) Proxy.newProxyInstance(Player.class.getClassLoader(), new Class<?>[]{Player.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "getUniqueId" -> id;
                    case "getUsername" -> name;
                    case "getRemoteAddress" -> remote;
                    default -> throw new AssertionError(method);
                });
    }

    /** The bundled config.yml as a mutable tree. */
    @SuppressWarnings("unchecked")
    public static Map<String, Object> bundledConfig() {
        try (InputStream input = TestSupport.class.getResourceAsStream("/config.yml")) {
            Object loaded = new Yaml(new SafeConstructor(new LoaderOptions())).load(input);
            return deepCopy((Map<String, Object>) loaded);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    public static Settings settings(Consumer<Map<String, Object>> change) {
        Map<String, Object> config = bundledConfig();
        // Cheap hashing keeps the tests fast; production defaults are checked in PasswordHasherTest.
        section(config, "hashing").put("memory-kib", 8192);
        section(config, "hashing").put("iterations", 1);
        // Most tests exercise every step at once: a web grant, then a password or browser login. The bundled
        // defaults are checked in SettingsAndMessagesTest.
        section(config, "join").put("require-web-grant", true);
        section(config, "join").put("login-methods", new java.util.ArrayList<>(java.util.List.of("password", "browser")));
        change.accept(config);
        return SettingsLoader.parse(config, name -> null);
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> section(Map<String, Object> config, String key) {
        return (Map<String, Object>) config.get(key);
    }

    public static SqlAccountStore store() {
        JdbcDataSource source = new JdbcDataSource();
        source.setURL("jdbc:h2:mem:crackauth" + UUID.randomUUID().toString().replace("-", "")
                + ";MODE=MariaDB;DB_CLOSE_DELAY=-1;DATABASE_TO_LOWER=TRUE");
        SqlAccountStore store = new SqlAccountStore(source, () -> { }, "crackauth_");
        try {
            store.migrate();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        return store;
    }

    /** Creates an invite link with the given limits and returns its token. */
    public static String invite(AccountStore store, Integer uses, Long expiresAt) {
        String token = InviteTokens.generate();
        try {
            store.createInvite(InviteTokens.hash(token), uses, expiresAt, "console", 0);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        return token;
    }

    /** Creates an account through a fresh invite and returns its id. */
    public static long account(AccountStore store, String name, String passwordHash, Account.Status status) {
        try {
            AccountStore.CreateResult result = store.create(name, passwordHash, null,
                    InviteTokens.hash(invite(store, 1, null)), 0);
            if (result != AccountStore.CreateResult.CREATED) {
                throw new IllegalStateException("Couldn't create " + name + ": " + result);
            }
            if (status != Account.Status.ACTIVE) {
                store.changeStatus(name.toLowerCase(java.util.Locale.ROOT), status);
            }
            return store.find(name.toLowerCase(java.util.Locale.ROOT)).orElseThrow().id();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /** Answers name lookups from a fixed map instead of asking Mojang. */
    public static final class FakePremium extends PremiumNames {
        public final Map<String, Answer> answers = new HashMap<>();
        public Answer fallback = Answer.FREE;
        public int calls;

        @Override
        protected Answer ask(String name) {
            calls++;
            return answers.getOrDefault(name, fallback);
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> deepCopy(Map<String, Object> source) {
        Map<String, Object> copy = new LinkedHashMap<>();
        source.forEach((key, value) -> copy.put(key, value instanceof Map<?, ?> map
                ? deepCopy((Map<String, Object>) map) : value));
        return copy;
    }
}
