package dev.tkkr.crackauth.velocity;

import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.minimessage.MiniMessage;
import net.kyori.adventure.text.minimessage.tag.resolver.Placeholder;
import net.kyori.adventure.text.minimessage.tag.resolver.TagResolver;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Messages from {@code messages.yml}, in MiniMessage, keyed by their dotted path such as {@code login.wrong}. Every
 * message can use {@code <url>} (the website) and {@code <host>} (the first cracked hostname); others are listed in
 * the bundled file. Placeholder values are inserted as plain text, so a player's name can't inject formatting.
 */
public final class Messages {
    /** The bundled messages.yml, flattened. */
    static final Map<String, String> DEFAULTS = flatten(bundled());

    /** Keys from before messages.yml, when messages lived flat under config.yml's messages:, and where they went. */
    public static final Map<String, String> LEGACY_KEYS = legacyKeys();

    private final Map<String, String> templates;
    private final String url;
    private final String host;

    public Messages(Map<String, String> overrides, String url, String host) {
        Map<String, String> merged = new LinkedHashMap<>(DEFAULTS);
        overrides.forEach((key, value) -> {
            if (DEFAULTS.containsKey(key)) {
                merged.put(key, value);
            }
        });
        this.templates = Map.copyOf(merged);
        this.url = url;
        this.host = host;
    }

    /** Keys in messages.yml that don't name a message, for a warning. */
    public static List<String> unknownKeys(Map<String, String> overrides) {
        List<String> unknown = new ArrayList<>();
        for (String key : overrides.keySet()) {
            if (!DEFAULTS.containsKey(key)) {
                unknown.add(key);
            }
        }
        return unknown;
    }

    public Component render(String key) {
        return render(key, Map.of());
    }

    public Component render(String key, Map<String, String> placeholders) {
        return render(key, placeholders, Map.of());
    }

    public Component render(String key, Map<String, String> placeholders, Map<String, Component> components) {
        TagResolver.Builder resolver = TagResolver.builder()
                .resolver(Placeholder.unparsed("url", url))
                .resolver(Placeholder.unparsed("host", host));
        placeholders.forEach((name, value) -> resolver.resolver(Placeholder.unparsed(name, value)));
        components.forEach((name, value) -> resolver.resolver(Placeholder.component(name, value)));
        Map<String, String> values = new HashMap<>(placeholders);
        values.put("url", url);
        values.put("host", host);
        String template = ClickArguments.fill(templates.getOrDefault(key, key), values);
        return MiniMessage.miniMessage().deserialize(template, resolver.build());
    }

    /** The message after its section's prefix: {@code prefixes.login} for {@code login.wrong}, and so on. */
    public Component reply(String key) {
        return reply(key, Map.of());
    }

    public Component reply(String key, Map<String, String> placeholders) {
        return reply(key, placeholders, Map.of());
    }

    public Component reply(String key, Map<String, String> placeholders, Map<String, Component> components) {
        Component message = render(key, placeholders, components);
        int dot = key.indexOf('.');
        String prefix = dot < 0 ? null : templates.get("prefixes." + key.substring(0, dot));
        return prefix == null || prefix.isEmpty() ? message : render("prefixes." + key.substring(0, dot)).append(message);
    }

    /** Flattens a messages.yml tree into dotted keys. A list becomes its lines. */
    public static Map<String, String> flatten(Map<?, ?> root) {
        Map<String, String> flat = new LinkedHashMap<>();
        flatten("", root, flat);
        return flat;
    }

    private static void flatten(String parent, Map<?, ?> node, Map<String, String> flat) {
        node.forEach((key, value) -> {
            String path = parent + key;
            if (value instanceof Map<?, ?> nested) {
                flatten(path + ".", nested, flat);
            } else if (value instanceof List<?> lines) {
                flat.put(path, String.join("\n", lines.stream().map(String::valueOf).toList()));
            } else if (value != null) {
                flat.put(path, value.toString());
            }
        });
    }

    private static Map<?, ?> bundled() {
        try (InputStream input = Messages.class.getResourceAsStream("/messages.yml")) {
            if (input == null) {
                throw new IllegalStateException("The bundled messages.yml is missing");
            }
            Object root = new Yaml(new SafeConstructor(new LoaderOptions()))
                    .load(new String(input.readAllBytes(), StandardCharsets.UTF_8));
            return (Map<?, ?>) root;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static Map<String, String> legacyKeys() {
        Map<String, String> keys = new LinkedHashMap<>();
        for (String key : List.of("rate-limited", "invalid-name", "not-registered", "wrong-case", "banned",
                "locked-out", "premium-check-failed", "no-grant", "not-configured", "not-authorized",
                "server-unavailable", "error", "account-disabled", "name-claimed", "renamed", "replaced", "kicked")) {
            keys.put(key, "disconnect." + key);
        }
        keys.put("login-denied", "disconnect.denied");
        keys.put("login-too-many", "disconnect.too-many");
        keys.put("login-timeout", "disconnect.timeout");
        for (String key : List.of("prompt", "prompt-browser", "prompt-password", "link", "approved", "success",
                "remembered", "password-disabled", "wrong", "not-needed", "already", "busy", "required")) {
            keys.put("login-" + key, "login." + key);
        }
        keys.put("server-denied", "login.server-denied");
        return Map.copyOf(keys);
    }
}
