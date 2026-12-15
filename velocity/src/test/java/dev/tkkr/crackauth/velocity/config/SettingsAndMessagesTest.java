package dev.tkkr.crackauth.velocity.config;

import dev.tkkr.crackauth.velocity.Messages;
import dev.tkkr.crackauth.velocity.TestSupport;
import net.kyori.adventure.text.serializer.plain.PlainTextComponentSerializer;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static dev.tkkr.crackauth.velocity.TestSupport.section;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SettingsAndMessagesTest {
    @Test
    void theBundledConfigIsValidAndStrict() {
        Settings settings = SettingsLoader.parse(TestSupport.bundledConfig(), name -> null);

        assertEquals(java.util.Set.of("cracked.example.net"), settings.hostnames());
        assertEquals(List.of("cracked"), settings.servers());
        assertEquals(List.of("cracked"), settings.serverOrder("cracked.example.net"));
        assertEquals(List.of(), settings.limboServers());
        assertFalse(settings.authenticateUnregistered());
        // Browser approval alone: join, click the link, approve.
        assertFalse(settings.join().requireWebGrant());
        assertEquals(java.util.Set.of(Settings.LoginMethod.BROWSER), settings.join().loginMethods());
        assertEquals("#7c3aed", settings.web().accentColor());
        assertEquals("X-Forwarded-For", settings.web().clientAddressHeader());
        assertEquals(java.time.Duration.ofDays(30), settings.web().rememberFor());
        assertEquals(10, settings.passwordPolicy().minLength());
        assertTrue(settings.passwordPolicy().forbidUsername());
        assertEquals(19456, settings.hashing().memoryKib());
        assertTrue(settings.crackedHost("CRACKED.example.net."));
        assertFalse(settings.crackedHost("play.example.net"));
    }

    @Test
    void theFirstHostnameStaysFirst() {
        List<String> names = List.of("zeta.example.net", "alpha.example.net", "mid.example.net", "beta.example.net");
        Settings settings = TestSupport.settings(config -> {
            Map<String, Object> hosts = new java.util.LinkedHashMap<>();
            names.forEach(name -> hosts.put(name, List.of("cracked")));
            config.put("forced-hosts", hosts);
        });
        assertEquals(names, List.copyOf(settings.hostnames()));
    }

    @Test
    void forcedHostsChooseTheFirstServerAndTheRestFollow() {
        Settings settings = TestSupport.settings(config -> {
            config.put("servers", List.of("lobby", "Survival", "creative"));
            Map<String, Object> hosts = new java.util.LinkedHashMap<>();
            hosts.put("Cracked.example.net.", List.of("lobby"));
            hosts.put("survival.example.net", List.of("survival", "creative", "SURVIVAL"));
            config.put("forced-hosts", hosts);
        });

        assertEquals(List.of("lobby", "Survival", "creative"), settings.serverOrder("cracked.example.net"));
        // Names take the spelling from servers, and a repeat is dropped.
        assertEquals(List.of("Survival", "creative", "lobby"), settings.serverOrder("SURVIVAL.example.net"));
        assertEquals(List.of("lobby", "Survival", "creative"), settings.serverOrder("gone.example.net"));
        assertEquals(List.of("lobby", "Survival", "creative"), settings.serverOrder(null));
        assertTrue(settings.crackedHost("cracked.example.net"));
        assertTrue(settings.crackedServer("survival"));
        assertTrue(settings.crackedServer("CREATIVE"));
        assertFalse(settings.crackedServer("premium"));
    }

    @Test
    void limboServersComeLast() {
        Settings settings = TestSupport.settings(config -> {
            config.put("servers", List.of("lobby", "survival"));
            config.put("limbo-servers", List.of("Limbo", "backup-limbo"));
            config.put("forced-hosts", Map.of("cracked.example.net", List.of("survival")));
        });

        assertEquals(List.of("survival", "lobby"), settings.serverOrder("cracked.example.net"));
        assertEquals(List.of("survival", "lobby", "Limbo", "backup-limbo"), settings.fallbackOrder("cracked.example.net"));
        assertTrue(settings.limboServer("limbo"));
        assertFalse(settings.limboServer("lobby"));
        // A limbo server has no mod, so it's never one of the servers.
        assertFalse(settings.crackedServer("limbo"));

        assertThrows(IllegalArgumentException.class, () -> TestSupport.settings(config ->
                config.put("limbo-servers", List.of("Cracked"))));
        assertThrows(IllegalArgumentException.class, () -> TestSupport.settings(config ->
                config.put("limbo-servers", List.of("limbo", "LIMBO"))));
        assertThrows(IllegalArgumentException.class, () -> TestSupport.settings(config ->
                config.put("limbo-servers", List.of(""))));
        assertThrows(IllegalArgumentException.class, () -> TestSupport.settings(config -> {
            config.put("limbo-servers", List.of("limbo"));
            config.put("forced-hosts", Map.of("cracked.example.net", List.of("limbo")));
        }));
    }

    @Test
    void refusesServersAndForcedHostsThatDontAddUp() {
        assertThrows(IllegalArgumentException.class, () -> TestSupport.settings(config ->
                config.put("servers", List.of())));
        assertThrows(IllegalArgumentException.class, () -> TestSupport.settings(config ->
                config.put("servers", List.of("cracked", "Cracked"))));
        assertThrows(IllegalArgumentException.class, () -> TestSupport.settings(config ->
                config.put("servers", List.of("cracked", " "))));
        assertThrows(IllegalArgumentException.class, () -> TestSupport.settings(config ->
                config.put("forced-hosts", Map.of())));
        assertThrows(IllegalArgumentException.class, () -> TestSupport.settings(config ->
                config.put("forced-hosts", Map.of("cracked.example.net", List.of()))));
        assertThrows(IllegalArgumentException.class, () -> TestSupport.settings(config ->
                config.put("forced-hosts", Map.of("cracked.example.net", List.of("premium")))));
        assertThrows(IllegalArgumentException.class, () -> TestSupport.settings(config ->
                config.put("forced-hosts", Map.of("cracked.example.net", "cracked"))));
        assertThrows(IllegalArgumentException.class, () -> TestSupport.settings(config ->
                config.put("forced-hosts", Map.of("a.example.net", List.of("cracked"),
                        "A.example.net.", List.of("cracked")))));
        assertThrows(IllegalArgumentException.class, () -> TestSupport.settings(config ->
                config.put("forced-hosts", List.of("cracked.example.net"))));
        // The keys these replaced.
        assertThrows(IllegalArgumentException.class, () -> TestSupport.settings(config ->
                config.put("server", "cracked")));
        assertThrows(IllegalArgumentException.class, () -> TestSupport.settings(config ->
                config.put("hostnames", List.of("cracked.example.net"))));
    }

    @Test
    void refusesConfigurationsThatLetAnyoneIn() {
        assertThrows(IllegalArgumentException.class, () -> TestSupport.settings(config -> {
            section(config, "join").put("require-web-grant", false);
            section(config, "join").put("login-methods", List.of());
        }));
        assertThrows(IllegalArgumentException.class, () -> TestSupport.settings(config ->
                section(config, "join").put("require-password", false)));
        assertThrows(IllegalArgumentException.class, () -> TestSupport.settings(config ->
                section(config, "join").put("login-methods", List.of("password", "magic"))));
        assertThrows(IllegalArgumentException.class, () -> TestSupport.settings(config -> {
            section(config, "join").put("login-methods", List.of("browser"));
            section(config, "join").put("require-web-grant", false);
            section(config, "web").put("enabled", false);
        }));
        assertThrows(IllegalArgumentException.class, () -> TestSupport.settings(config ->
                section(config, "web").put("accent-color", "red")));
        assertThrows(IllegalArgumentException.class, () -> TestSupport.settings(config ->
                section(config, "web").put("title", "Cracked access")));
        assertThrows(IllegalArgumentException.class, () -> TestSupport.settings(config ->
                config.put("renames", "sometimes")));
        assertEquals(Settings.Renames.WHEN_TAKEN, TestSupport.settings(config -> { }).renames());
        assertEquals(Settings.Renames.WHEN_TAKEN, TestSupport.settings(config -> config.remove("renames")).renames());
        assertEquals(Settings.Renames.NEVER, TestSupport.settings(config -> config.put("renames", "never")).renames());
        // Either method alone, or the grant alone, is fine.
        TestSupport.settings(config -> section(config, "join").put("login-methods", List.of("browser")));
        TestSupport.settings(config -> section(config, "join").put("login-methods", List.of()));
        assertThrows(IllegalArgumentException.class, () -> TestSupport.settings(config ->
                section(config, "web").put("signup", Map.of("enabled", true))));
        assertThrows(IllegalArgumentException.class, () -> TestSupport.settings(config -> {
            section(config, "password-policy").put("min-length", 20);
            section(config, "password-policy").put("max-length", 12);
        }));
        assertThrows(IllegalArgumentException.class, () -> TestSupport.settings(config ->
                section(config, "password-policy").put("max-length", 300)));
        assertThrows(IllegalArgumentException.class, () -> TestSupport.settings(config ->
                section(config, "web").put("trusted-proxies", List.of("proxy.example.com"))));
        assertThrows(IllegalArgumentException.class, () -> TestSupport.settings(config ->
                section(config, "database").put("table-prefix", "x; DROP TABLE y")));
        assertThrows(IllegalArgumentException.class, () -> TestSupport.settings(config ->
                section(config, "join").put("ipv4-prefix", 0)));
    }


    @Test
    void everyDefaultMessageRendersAndPlaceholdersCannotInjectFormatting() {
        Messages messages = new Messages(Map.of(), "https://cracked.example.net", "cracked.example.net");
        var plain = PlainTextComponentSerializer.plainText();

        assertEquals("Log in with /login <password> within 60 seconds.",
                plain.serialize(messages.render("login.prompt-password", Map.of("seconds", "60"))));
        assertEquals("CrackAuth » Log in with /login <password> within 60 seconds.",
                plain.serialize(messages.reply("login.prompt-password", Map.of("seconds", "60"))));
        assertTrue(plain.serialize(messages.render("disconnect.no-grant", Map.of("minutes", "10")))
                .contains("Sign in at https://cracked.example.net,"));
        assertEquals("Your account name is <red>x</red>. Join with exactly that name.",
                plain.serialize(messages.render("disconnect.wrong-case", Map.of("name", "<red>x</red>"))));
        assertEquals(List.of("nope"), Messages.unknownKeys(Map.of("nope", "x", "disconnect.banned", "y")));
        assertEquals("custom", plain.serialize(new Messages(Map.of("disconnect.banned", "custom"), "u", "h")
                .render("disconnect.banned")));
        assertEquals("CrackAuth » Use /crackauth help to view available commands.",
                plain.serialize(messages.reply("crackauth.status-help")));
        // Each command has its own prefix, and '' turns it off.
        Messages custom = new Messages(Map.of("prefixes.crackauth", "[A] ", "prefixes.login", ""), "u", "h");
        assertEquals("[A] Deleted x.", plain.serialize(custom.reply("crackauth.deleted", Map.of("name", "x"))));
        assertEquals("Logged in. Welcome, x.", plain.serialize(custom.reply("login.success", Map.of("name", "x"))));
        // A server that gave no reason for a kick gets one, rather than a blank line.
        assertEquals("CrackAuth » You were sent to limbo.\nThe server isn't responding.",
                plain.serialize(messages.reply("login.server-moved", Map.of("server", "limbo"),
                        Map.of("reason", messages.render("disconnect.unreachable")))));
        // Every old config.yml key still names a message.
        Messages.LEGACY_KEYS.values().forEach(key -> assertTrue(Messages.unknownKeys(Map.of(key, "")).isEmpty(), key));
    }

    @Test
    void rememberedLoginsAreOffUnlessALengthOfTimeIsSet() {
        java.util.function.Function<Object, java.time.Duration> remember = value -> TestSupport.settings(config ->
                TestSupport.section(config, "join").put("remember-login", value)).join().rememberLogin();

        assertEquals(java.time.Duration.ZERO, SettingsLoader.parse(TestSupport.bundledConfig(), name -> null)
                .join().rememberLogin());
        assertEquals(java.time.Duration.ZERO, remember.apply("off"));
        // YAML reads an unquoted off as false.
        assertEquals(java.time.Duration.ZERO, remember.apply(false));
        assertEquals(java.time.Duration.ZERO, remember.apply(0));
        assertEquals(java.time.Duration.ofDays(1), remember.apply("1d"));
        assertEquals(java.time.Duration.ofDays(7), remember.apply("7d"));
        assertEquals(java.time.Duration.ofDays(14), remember.apply("2w"));
        assertEquals(java.time.Duration.ofHours(36), remember.apply("1d12h"));
        assertEquals(java.time.Duration.ofHours(12), remember.apply("12H"));
        for (Object bad : new Object[] {"forever", "7", "0d", "400d", "1d 2h", true, 7}) {
            assertThrows(IllegalArgumentException.class, () -> remember.apply(bad), String.valueOf(bad));
        }
        assertFalse(TestSupport.settings(config -> {
            TestSupport.section(config, "join").put("remember-login", "7d");
            TestSupport.section(config, "join").put("login-methods", new java.util.ArrayList<>());
        }).join().remembersLogins());
    }

    @Test
    void theAddressHeaderMustBeAHeaderName() {
        assertEquals("CF-Connecting-IP", TestSupport.settings(config -> TestSupport.section(config, "web")
                .put("client-address-header", "CF-Connecting-IP")).web().clientAddressHeader());
        for (String bad : new String[] {"", "X Forwarded", "X-Forwarded-For:", "Forwarded\r\nX: y"}) {
            assertThrows(IllegalArgumentException.class, () -> TestSupport.settings(config ->
                    TestSupport.section(config, "web").put("client-address-header", bad)), bad);
        }
    }

    @Test
    void trustedProxiesTakeAddressesAndRanges() {
        java.util.function.Function<List<String>, List<String>> proxies = values -> TestSupport.settings(config ->
                section(config, "web").put("trusted-proxies", values)).web().trustedProxies().stream()
                .map(Object::toString).toList();

        assertEquals(List.of("127.0.0.1/32", "0:0:0:0:0:0:0:1/128"),
                SettingsLoader.parse(TestSupport.bundledConfig(), name -> null).web().trustedProxies().stream()
                        .map(Object::toString).toList());
        assertEquals(List.of("173.245.48.0/20", "2400:cb00:0:0:0:0:0:0/32", "10.0.0.0/8", "192.0.2.1/32"),
                proxies.apply(List.of("173.245.48.0/20", "2400:cb00::/32", " 10.0.0.0/8 ", "::ffff:192.0.2.1")));
        assertEquals(List.of("10.0.0.0/8"), proxies.apply(List.of("::ffff:10.0.0.0/104")));
        for (String bad : new String[] {"10.1.2.3/8", "10.0.0.0/33", "0.0.0.0/0", "1.0.0.0/7", "::/0",
                "2001:db8::/129", "10.0.0.0/", "10.0.0.0/x", "proxy.example.com/24", "10.0.0.0/8/8"}) {
            assertThrows(IllegalArgumentException.class, () -> proxies.apply(List.of(bad)), bad);
        }
        IllegalArgumentException hint = assertThrows(IllegalArgumentException.class,
                () -> proxies.apply(List.of("10.1.2.3/8")));
        assertTrue(hint.getMessage().contains("did you mean 10.0.0.0/8?"), hint.getMessage());
    }
}
