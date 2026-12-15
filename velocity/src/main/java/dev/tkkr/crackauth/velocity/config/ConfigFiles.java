package dev.tkkr.crackauth.velocity.config;

import dev.tkkr.crackauth.velocity.Messages;
import org.yaml.snakeyaml.DumperOptions;
import org.yaml.snakeyaml.nodes.MappingNode;
import org.yaml.snakeyaml.nodes.Node;
import org.yaml.snakeyaml.nodes.NodeTuple;
import org.yaml.snakeyaml.nodes.ScalarNode;
import org.yaml.snakeyaml.nodes.SequenceNode;
import org.yaml.snakeyaml.nodes.Tag;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;

/**
 * Loads {@code config.yml} and {@code messages.yml}, creating them if needed and adding keys that a newer version
 * introduced. Messages that older versions kept under {@code messages:} in config.yml are moved to messages.yml.
 * Neither file is written unless both are valid.
 */
public final class ConfigFiles {
    /** What was loaded, and what to tell the administrator about it. */
    public record Loaded(Settings settings, Map<String, String> messages, List<String> notes) {
    }

    private ConfigFiles() {
    }

    public static Loaded load(Path directory, Function<String, String> environment) throws IOException {
        List<String> notes = new ArrayList<>();
        // forced-hosts holds the administrator's hostnames: its bundled entry must never be added to their list.
        YamlFile config = YamlFile.open(directory, "config.yml", Set.of("forced-hosts"),
                file -> migrateServers(file, notes));
        Map<String, Object> values = config.values();
        Object legacy = values.remove("messages");
        Settings settings = SettingsLoader.parse(values, environment);

        YamlFile messagesFile = YamlFile.open(directory, "messages.yml");
        if (config.remove("messages")) {
            if (legacy instanceof Map<?, ?> old && !old.isEmpty()) {
                List<String> dropped = new ArrayList<>();
                for (Map.Entry<?, ?> entry : old.entrySet()) {
                    String key = String.valueOf(entry.getKey());
                    String moved = Messages.LEGACY_KEYS.get(key);
                    if (moved == null || entry.getValue() == null
                            || !messagesFile.setText(moved, entry.getValue().toString())) {
                        dropped.add(key);
                    }
                }
                notes.add("moved the messages in config.yml to messages.yml"
                        + (dropped.isEmpty() ? "" : "; these weren't CrackAuth messages and were dropped: "
                        + String.join(", ", dropped)));
            }
        }
        Map<String, String> messages = new LinkedHashMap<>(Messages.flatten(messagesFile.values()));
        for (String key : Messages.unknownKeys(messages)) {
            notes.add("messages.yml " + key + " isn't a CrackAuth message and is ignored");
        }
        if (!config.added().isEmpty()) {
            notes.add("added new settings to config.yml with their defaults: " + String.join(", ", config.added()));
        }
        if (!messagesFile.upgraded().isEmpty()) {
            notes.add("updated messages you hadn't changed to their new defaults: "
                    + String.join(", ", messagesFile.upgraded()));
        }
        if (!messagesFile.retired().isEmpty()) {
            notes.add("removed messages CrackAuth no longer uses: " + String.join(", ", messagesFile.retired()));
        }
        if (!messagesFile.added().isEmpty()) {
            notes.add("added new messages to messages.yml: " + String.join(", ", messagesFile.added()));
        }
        // Messages first: if writing config.yml then fails, its old messages are moved again next time.
        messagesFile.save();
        config.save();
        return new Loaded(settings, Map.copyOf(messages), List.copyOf(notes));
    }

    /**
     * Earlier versions had a list of {@code hostnames} and one {@code server}. They become {@code servers}, holding
     * that server, and {@code forced-hosts}, sending each hostname to it.
     */
    private static void migrateServers(YamlFile config, List<String> notes) throws IOException {
        Node hostnames = config.get("hostnames");
        Node server = config.get("server");
        // Earlier versions filled in server: cracked when it was missing.
        String legacy = server instanceof ScalarNode scalar ? scalar.getValue() : "cracked";
        List<String> moved = new ArrayList<>();
        if (server instanceof ScalarNode && config.get("servers") == null) {
            config.replace("server", "servers",
                    new SequenceNode(Tag.SEQ, List.of(scalar(legacy)), DumperOptions.FlowStyle.BLOCK));
            moved.add("server to servers");
        }
        if (hostnames instanceof SequenceNode list && config.get("forced-hosts") == null
                && list.getValue().stream().allMatch(ScalarNode.class::isInstance)) {
            List<NodeTuple> hosts = new ArrayList<>();
            for (Node host : list.getValue()) {
                hosts.add(new NodeTuple(scalar(((ScalarNode) host).getValue()),
                        new SequenceNode(Tag.SEQ, List.of(scalar(legacy)), DumperOptions.FlowStyle.FLOW)));
            }
            config.replace("hostnames", "forced-hosts", new MappingNode(Tag.MAP, hosts, DumperOptions.FlowStyle.BLOCK));
            moved.add("hostnames to forced-hosts");
        }
        if (!moved.isEmpty()) {
            notes.add("moved " + String.join(" and ", moved) + " in config.yml");
        }
    }

    private static ScalarNode scalar(String value) {
        return new ScalarNode(Tag.STR, value, null, null, DumperOptions.ScalarStyle.PLAIN);
    }
}
