package dev.tkkr.crackauth.velocity.config;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ConfigFilesTest {
    @TempDir
    Path directory;

    @Test
    void writesBothBundledFilesOnFirstStart() throws IOException {
        ConfigFiles.Loaded loaded = ConfigFiles.load(directory, name -> null);

        assertEquals(bundled("config.yml"), Files.readString(directory.resolve("config.yml")));
        assertEquals(bundled("messages.yml"), Files.readString(directory.resolve("messages.yml")));
        assertTrue(loaded.notes().isEmpty(), loaded.notes().toString());
        assertEquals(List.of("cracked"), loaded.settings().servers());
    }

    @Test
    void addsMissingKeysAndKeepsWhatWasThere() throws IOException {
        Files.writeString(directory.resolve("config.yml"), """
                # my comment
                forced-hosts:
                  play.example.org: [survival]
                servers:
                  - survival
                join:
                  # kept
                  max-attempts: 5
                """);
        Files.writeString(directory.resolve("messages.yml"), """
                prefixes:
                  crackauth: '[CA] '
                login:
                  wrong: 'Nope'
                """);

        ConfigFiles.Loaded loaded = ConfigFiles.load(directory, name -> null);

        String config = Files.readString(directory.resolve("config.yml"));
        assertTrue(config.contains("# my comment"), config);
        assertTrue(config.contains("  play.example.org: [survival]"), config);
        // The bundled example hostname is never added to the administrator's own.
        assertFalse(config.contains("cracked.example.net:"), config);
        assertTrue(config.contains("servers:\n  - survival"), config);
        assertTrue(config.contains("only servers where there is nothing to do but wait."), config);
        assertTrue(config.contains("limbo-servers: []"), config);
        assertTrue(config.contains("  # kept\n  max-attempts: 5"), config);
        // A new key arrives with its comment.
        assertTrue(config.contains("# Seconds a player has to log in before they're disconnected.\n"
                + "  login-timeout-seconds: 120"), config);
        assertTrue(config.contains("remember-login: off"), config);
        assertTrue(config.contains("password-policy:"), config);
        assertEquals(5, loaded.settings().join().maxAttempts());
        assertEquals(List.of("survival"), loaded.settings().servers());
        assertEquals(java.util.Set.of("play.example.org"), loaded.settings().hostnames());

        String messages = Files.readString(directory.resolve("messages.yml"));
        assertTrue(messages.contains("crackauth: '[CA] '"), messages);
        assertTrue(messages.contains("wrong: 'Nope'"), messages);
        assertTrue(messages.contains("login: '<color:#7c3aed>"), messages);
        assertTrue(messages.contains("  descriptions:\n    audit: "), messages);
        assertEquals("[CA] ", loaded.messages().get("prefixes.crackauth"));
        assertEquals("Nope", loaded.messages().get("login.wrong"));
        assertTrue(loaded.notes().stream().anyMatch(note -> note.contains("join.login-timeout-seconds")),
                loaded.notes().toString());

        // Once filled in, nothing changes on the next load.
        ConfigFiles.Loaded again = ConfigFiles.load(directory, name -> null);
        assertEquals(config, Files.readString(directory.resolve("config.yml")));
        assertEquals(messages, Files.readString(directory.resolve("messages.yml")));
        assertTrue(again.notes().isEmpty(), again.notes().toString());
        // The result still parses to the same settings.
        assertEquals(loaded.settings(), again.settings());
    }

    @Test
    void movesHostnamesAndServerToForcedHostsAndServers() throws IOException {
        Files.writeString(directory.resolve("config.yml"), """
                # CrackAuth: lets invited players without a Minecraft account join ONE server on this proxy.

                # Hostnames players type to reach the cracked server.
                hostnames:
                  - cracked.example.org
                  - other.example.org

                # The server from velocity.toml's [servers] that cracked players are sent to and confined to.
                server: survival

                renames: always
                """);

        ConfigFiles.Loaded loaded = ConfigFiles.load(directory, name -> null);

        assertEquals(List.of("survival"), loaded.settings().servers());
        assertEquals(List.of("cracked.example.org", "other.example.org"), List.copyOf(loaded.settings().hostnames()));
        assertEquals(List.of("survival"), loaded.settings().serverOrder("other.example.org"));
        assertEquals(Settings.Renames.ALWAYS, loaded.settings().renames());
        assertTrue(loaded.notes().contains("moved server to servers and hostnames to forced-hosts in config.yml"),
                loaded.notes().toString());
        String config = Files.readString(directory.resolve("config.yml"));
        assertFalse(config.contains("hostnames:"), config);
        assertFalse(config.contains("server:"), config);
        assertFalse(config.contains("ONE server"), config);
        assertFalse(config.contains("cracked.example.net:"), config);
        // The new keys come with their bundled comments.
        assertTrue(config.contains("like velocity.toml's\n# [forced-hosts]"), config);
        assertTrue(config.contains("forced-hosts:\n  cracked.example.org: [survival]\n  other.example.org: [survival]\n"),
                config);
        assertTrue(config.contains("must run the CrackAuth mod.\nservers:\n  - survival\n"), config);

        ConfigFiles.Loaded again = ConfigFiles.load(directory, name -> null);
        assertEquals(config, Files.readString(directory.resolve("config.yml")));
        assertTrue(again.notes().isEmpty(), again.notes().toString());
        assertEquals(loaded.settings(), again.settings());
    }

    @Test
    void anOldConfigWithoutServerMovesToTheOldDefault() throws IOException {
        Files.writeString(directory.resolve("config.yml"), "hostnames:\n  - cracked.example.org\n");

        ConfigFiles.Loaded loaded = ConfigFiles.load(directory, name -> null);

        assertEquals(List.of("cracked"), loaded.settings().servers());
        assertEquals(List.of("cracked.example.org"), List.copyOf(loaded.settings().hostnames()));
    }

    @Test
    void movesMessagesOutOfConfig() throws IOException {
        Files.writeString(directory.resolve("config.yml"), bundled("config.yml") + """
                messages:
                  banned: '<red>Gone.</red>'
                  login-wrong: 'Try again, <remaining> left'
                  made-up: 'x'
                """);

        ConfigFiles.Loaded loaded = ConfigFiles.load(directory, name -> null);

        assertFalse(Files.readString(directory.resolve("config.yml")).contains("messages:"));
        String messages = Files.readString(directory.resolve("messages.yml"));
        assertTrue(messages.contains("banned: '<red>Gone.</red>'"), messages);
        assertEquals("<red>Gone.</red>", loaded.messages().get("disconnect.banned"));
        assertEquals("Try again, <remaining> left", loaded.messages().get("login.wrong"));
        assertTrue(loaded.notes().stream().anyMatch(note -> note.contains("made-up")), loaded.notes().toString());
    }

    @Test
    void messagesStillAtAnEarlierDefaultGetTheNewOne() throws IOException {
        Files.writeString(directory.resolve("messages.yml"), """
                login:
                  # mine
                  prompt-password: '<gold>Log in with <white>/login \\<password></white> within <seconds> seconds.</gold>'
                crackauth:
                  invites-revoke: '<red>[x]</red>'
                  invites-none: '<gray>No invite links work right now. Create one with /crackauth invite.</gray>'
                """);

        ConfigFiles.Loaded loaded = ConfigFiles.load(directory, name -> null);

        assertTrue(loaded.messages().get("login.prompt-password").contains("<click:suggest_command:\"/login \">"));
        assertTrue(loaded.messages().get("crackauth.invites-none").contains("<click:"));
        // Changed by the administrator, so kept.
        assertEquals("<red>[x]</red>", loaded.messages().get("crackauth.invites-revoke"));
        String file = Files.readString(directory.resolve("messages.yml"));
        assertTrue(file.contains("  # mine\n  prompt-password: '<gold>Log in with <click:"), file);
        assertTrue(loaded.notes().stream().anyMatch(note -> note.contains("login.prompt-password, "
                + "crackauth.invites-none")), loaded.notes().toString());
    }

    @Test
    void retiredMessagesGoUnlessChanged() throws IOException {
        Map<String, List<String>> superseded = new org.yaml.snakeyaml.Yaml().<Map<String, Map<String, List<String>>>>load(
                bundled("superseded.yml")).get("messages.yml");
        String oldHelp = superseded.get("crackauth.help").get(0);
        Files.writeString(directory.resolve("messages.yml"), "crackauth:\n  help: |-\n"
                + oldHelp.lines().map(line -> "    " + line + "\n").reduce("", String::concat));
        ConfigFiles.Loaded loaded = ConfigFiles.load(directory, name -> null);
        assertFalse(loaded.messages().containsKey("crackauth.help"));
        assertFalse(Files.readString(directory.resolve("messages.yml")).contains("  help: |-"));
        assertTrue(loaded.notes().contains("removed messages CrackAuth no longer uses: crackauth.help"),
                loaded.notes().toString());

        Files.writeString(directory.resolve("messages.yml"), "crackauth:\n  help: 'my own'\n");
        loaded = ConfigFiles.load(directory, name -> null);
        assertTrue(Files.readString(directory.resolve("messages.yml")).contains("help: 'my own'"));
        assertTrue(loaded.notes().stream().anyMatch(note -> note.contains("crackauth.help isn't a CrackAuth message")),
                loaded.notes().toString());
    }

    @Test
    void everySupersededMessageIsAnEarlierVersionOfOneThatExists() throws IOException {
        var parse = new org.yaml.snakeyaml.Yaml(new org.yaml.snakeyaml.constructor.SafeConstructor(
                new org.yaml.snakeyaml.LoaderOptions()));
        Map<String, String> current = dev.tkkr.crackauth.velocity.Messages.flatten(parse.load(bundled("messages.yml")));
        Map<String, Map<String, List<String>>> superseded = parse.load(bundled("superseded.yml"));
        superseded.get("messages.yml").forEach((key, old) -> assertFalse(old.contains(current.get(key)), key));
        // A retired key is just one that no longer exists.
        assertFalse(current.containsKey("crackauth.help"));
    }

    @Test
    void duplicateForcedHostIsRejectedBeforeWritingDefaults() throws IOException {
        String duplicate = """
                servers: [survival, creative]
                forced-hosts:
                  play.example.org: [survival]
                  play.example.org: [creative]
                """;
        Path config = directory.resolve("config.yml");
        Files.writeString(config, duplicate);
        assertThrows(IOException.class, () -> ConfigFiles.load(directory, name -> null));
        assertEquals(duplicate, Files.readString(config));
    }

    @Test
    void anInvalidConfigIsNeverRewritten() throws IOException {
        String broken = "join:\n  max-attempts: lots\n";
        Files.writeString(directory.resolve("config.yml"), broken);

        assertThrows(IllegalArgumentException.class, () -> ConfigFiles.load(directory, name -> null));
        assertEquals(broken, Files.readString(directory.resolve("config.yml")));
        assertFalse(Files.exists(directory.resolve("messages.yml")));
    }

    private static String bundled(String name) throws IOException {
        try (InputStream input = ConfigFilesTest.class.getResourceAsStream("/" + name)) {
            return new String(input.readAllBytes(), StandardCharsets.UTF_8);
        }
    }
}
