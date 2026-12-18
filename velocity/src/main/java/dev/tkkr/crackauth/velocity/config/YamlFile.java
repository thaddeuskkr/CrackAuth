package dev.tkkr.crackauth.velocity.config;

import org.yaml.snakeyaml.DumperOptions;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;
import org.yaml.snakeyaml.nodes.MappingNode;
import org.yaml.snakeyaml.nodes.Node;
import org.yaml.snakeyaml.nodes.NodeTuple;
import org.yaml.snakeyaml.nodes.ScalarNode;
import org.yaml.snakeyaml.nodes.Tag;
import org.yaml.snakeyaml.representer.Representer;

import java.io.IOException;
import java.io.InputStream;
import java.io.StringReader;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * A YAML file in the data directory, kept in step with its bundled default: keys missing from the file, at any depth,
 * are added with their default value and comments. Values already there, and their comments, are kept, except a
 * value still equal to an earlier default (listed in the bundled {@code superseded.yml}), which was never changed and
 * becomes the current default. Nothing is written until {@link #save()}, so an invalid file is never touched.
 */
public final class YamlFile {
    private static final Map<String, Map<String, List<String>>> SUPERSEDED = superseded();

    private final Path path;
    private final Yaml yaml;
    private final MappingNode root;
    /** The bundled file's top level, for the keys and comments that migrated keys take. */
    private final MappingNode defaults;
    private final List<String> added = new ArrayList<>();
    private final List<String> upgraded = new ArrayList<>();
    private final List<String> retired = new ArrayList<>();
    /** The bundled text, written as it is when the file doesn't exist yet and nothing else changed. */
    private final String fresh;
    private boolean changed;
    private boolean edited;

    private YamlFile(Path path, Yaml yaml, MappingNode root, MappingNode defaults, String fresh) {
        this.path = path;
        this.yaml = yaml;
        this.root = root;
        this.defaults = defaults;
        this.fresh = fresh;
        this.changed = fresh != null;
    }

    /** Changes an existing file before missing keys are added, such as moving a setting to its new name. */
    @FunctionalInterface
    public interface Migration {
        void migrate(YamlFile file) throws IOException;
    }

    /** Reads {@code directory/name}, or the bundled {@code /name} if it doesn't exist, and adds missing keys. */
    public static YamlFile open(Path directory, String name) throws IOException {
        return open(directory, name, Set.of(), file -> {
        });
    }

    /**
     * Like {@link #open(Path, String)}, running {@code migration} on an existing file first. The sections at the
     * dotted keys in {@code freeForm} hold the administrator's own keys, so their bundled entries are examples and
     * are only added when the whole section is missing.
     */
    public static YamlFile open(Path directory, String name, Set<String> freeForm, Migration migration)
            throws IOException {
        String defaults;
        try (InputStream resource = YamlFile.class.getResourceAsStream("/" + name)) {
            if (resource == null) {
                throw new IOException("The bundled " + name + " is missing");
            }
            defaults = new String(resource.readAllBytes(), StandardCharsets.UTF_8);
        }
        LoaderOptions loader = new LoaderOptions();
        loader.setProcessComments(true);
        DumperOptions dumper = new DumperOptions();
        dumper.setProcessComments(true);
        dumper.setIndent(2);
        dumper.setIndicatorIndent(2);
        dumper.setIndentWithIndicator(true);
        dumper.setSplitLines(false);
        dumper.setWidth(Integer.MAX_VALUE);
        Yaml yaml = new Yaml(new SafeConstructor(loader), new Representer(dumper), dumper, loader);

        Path path = directory.resolve(name);
        MappingNode bundled = mapping(yaml.compose(new StringReader(defaults)), "The bundled " + name);
        if (Files.notExists(path)) {
            return new YamlFile(path, yaml, bundled, bundled, defaults);
        }
        Node current = yaml.compose(new StringReader(Files.readString(path, StandardCharsets.UTF_8)));
        if (current == null) {
            // An empty file: start over from the defaults.
            return new YamlFile(path, yaml, bundled, bundled, defaults);
        }
        YamlFile file = new YamlFile(path, yaml, mapping(current, name), bundled, null);
        migration.migrate(file);
        file.upgrade(file.root, bundled, "", SUPERSEDED.getOrDefault(name, Map.of()));
        file.addMissing(file.root, bundled, "", freeForm);
        return file;
    }

    /** The file's contents as plain maps, lists and scalars. */
    @SuppressWarnings("unchecked")
    public Map<String, Object> values() {
        StringWriter text = new StringWriter();
        yaml.serialize(root, text);
        Object loaded = new Yaml(new SafeConstructor(new LoaderOptions())).load(text.toString());
        Map<String, Object> result = new LinkedHashMap<>();
        if (loaded instanceof Map<?, ?> map) {
            map.forEach((key, value) -> result.put(String.valueOf(key), value));
        }
        return result;
    }

    /** The dotted keys that were missing and got their defaults. */
    public List<String> added() {
        return List.copyOf(added);
    }

    /** The dotted keys whose earlier default was replaced with the current one. */
    public List<String> upgraded() {
        return List.copyOf(upgraded);
    }

    /** The dotted keys that a newer version no longer uses, removed because they still had their old default. */
    public List<String> retired() {
        return List.copyOf(retired);
    }

    /** Takes a top-level key out of the file, returning whether it was there. */
    public boolean remove(String key) throws IOException {
        for (Iterator<NodeTuple> tuples = root.getValue().iterator(); tuples.hasNext(); ) {
            if (key(tuples.next()).equals(key)) {
                tuples.remove();
                edited = true;
                changed = true;
                return true;
            }
        }
        return false;
    }

    /** The value of a top-level key, or null if the file doesn't have it. */
    public Node get(String key) throws IOException {
        return find(root, key);
    }

    /**
     * Puts {@code key}, with the bundled file's comments for it, in place of the top-level key {@code old}, holding
     * {@code value}. The administrator's comments on {@code old} go with it, since they described the old setting.
     */
    public void replace(String old, String key, Node value) throws IOException {
        Node keyNode = null;
        for (NodeTuple tuple : defaults.getValue()) {
            if (key(tuple).equals(key)) {
                keyNode = tuple.getKeyNode();
            }
        }
        if (keyNode == null) {
            keyNode = new ScalarNode(Tag.STR, key, null, null, DumperOptions.ScalarStyle.PLAIN);
        }
        List<NodeTuple> tuples = root.getValue();
        for (int index = 0; index < tuples.size(); index++) {
            if (key(tuples.get(index)).equals(old)) {
                tuples.set(index, new NodeTuple(keyNode, value));
                edited = true;
                changed = true;
                return;
            }
        }
        throw new IOException(path.getFileName() + " has no " + old);
    }

    /** Sets the text at a dotted key such as {@code login.wrong}, if the key's parent sections exist. */
    public boolean setText(String dottedKey, String text) throws IOException {
        String[] parts = dottedKey.split("\\.");
        MappingNode section = root;
        for (int index = 0; index < parts.length - 1; index++) {
            Node next = find(section, parts[index]);
            if (!(next instanceof MappingNode nested)) {
                return false;
            }
            section = nested;
        }
        String last = parts[parts.length - 1];
        ScalarNode value = new ScalarNode(Tag.STR, text, null, null, DumperOptions.ScalarStyle.SINGLE_QUOTED);
        List<NodeTuple> tuples = section.getValue();
        for (int index = 0; index < tuples.size(); index++) {
            if (key(tuples.get(index)).equals(last)) {
                NodeTuple old = tuples.get(index);
                if (old.getValueNode() instanceof ScalarNode scalar && scalar.getValue().equals(text)) {
                    return true;
                }
                tuples.set(index, new NodeTuple(old.getKeyNode(), value));
                edited = true;
                changed = true;
                return true;
            }
        }
        tuples.add(new NodeTuple(new ScalarNode(Tag.STR, last, null, null, DumperOptions.ScalarStyle.PLAIN), value));
        edited = true;
        changed = true;
        return true;
    }

    /** Writes the file if anything was added or changed. */
    public void save() throws IOException {
        if (!changed) {
            return;
        }
        StringWriter text = new StringWriter();
        if (fresh != null && !edited) {
            text.write(fresh);
        } else {
            yaml.serialize(root, text);
        }
        Files.createDirectories(path.getParent());
        Path temp = Files.createTempFile(path.getParent(), "." + path.getFileName(), ".tmp");
        try {
            Files.writeString(temp, text.toString(), StandardCharsets.UTF_8);
            Files.move(temp, path, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } finally {
            Files.deleteIfExists(temp);
        }
        changed = false;
    }

    private void upgrade(MappingNode current, MappingNode defaults, String prefix,
                         Map<String, List<String>> superseded) throws IOException {
        if (superseded.isEmpty()) {
            return;
        }
        List<NodeTuple> tuples = current.getValue();
        for (int index = 0; index < tuples.size(); index++) {
            NodeTuple tuple = tuples.get(index);
            String key = key(tuple);
            Node replacement = find(defaults, key);
            if (tuple.getValueNode() instanceof MappingNode nested && replacement instanceof MappingNode more) {
                upgrade(nested, more, prefix + key + ".", superseded);
            } else if (tuple.getValueNode() instanceof ScalarNode scalar
                    && superseded.getOrDefault(prefix + key, List.of()).contains(scalar.getValue())) {
                if (replacement instanceof ScalarNode) {
                    tuples.set(index, new NodeTuple(tuple.getKeyNode(), replacement));
                    upgraded.add(prefix + key);
                } else if (replacement == null) {
                    // The key was retired and never changed, so it goes.
                    tuples.remove(index--);
                    retired.add(prefix + key);
                } else {
                    continue;
                }
                edited = true;
                changed = true;
            }
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Map<String, List<String>>> superseded() {
        try (InputStream input = YamlFile.class.getResourceAsStream("/superseded.yml")) {
            if (input == null) {
                return Map.of();
            }
            Object loaded = new Yaml(new SafeConstructor(new LoaderOptions()))
                    .load(new String(input.readAllBytes(), StandardCharsets.UTF_8));
            Map<String, Map<String, List<String>>> result = new LinkedHashMap<>();
            ((Map<String, Map<String, Object>>) loaded).forEach((file, keys) -> {
                Map<String, List<String>> values = new LinkedHashMap<>();
                keys.forEach((key, old) -> values.put(key, old instanceof List<?> list
                        ? list.stream().map(String::valueOf).toList() : List.of(String.valueOf(old))));
                result.put(file, Map.copyOf(values));
            });
            return Map.copyOf(result);
        } catch (IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }

    private void addMissing(MappingNode current, MappingNode defaults, String section, Set<String> freeForm)
            throws IOException {
        String prefix = section.isEmpty() ? "" : section + ".";
        Map<String, Node> values = new LinkedHashMap<>();
        for (NodeTuple tuple : current.getValue()) {
            String key = key(tuple);
            if (values.putIfAbsent(key, tuple.getValueNode()) != null) {
                throw new IOException(path.getFileName() + " has " + prefix + key + " twice");
            }
        }
        // Free-form sections still need duplicate checks before YAML is converted to maps.
        if (freeForm.contains(section)) {
            return;
        }
        for (NodeTuple tuple : defaults.getValue()) {
            String key = key(tuple);
            Node existing = values.get(key);
            if (existing == null) {
                current.getValue().add(tuple);
                added.add(prefix + key);
                changed = true;
            } else if (existing instanceof MappingNode nested && tuple.getValueNode() instanceof MappingNode more) {
                addMissing(nested, more, prefix + key, freeForm);
            }
        }
    }

    private static Node find(MappingNode mapping, String key) throws IOException {
        for (NodeTuple tuple : mapping.getValue()) {
            if (key(tuple).equals(key)) {
                return tuple.getValueNode();
            }
        }
        return null;
    }

    private static MappingNode mapping(Node node, String what) throws IOException {
        if (node instanceof MappingNode mapping) {
            return mapping;
        }
        throw new IOException(what + " must be a mapping of keys to values");
    }

    private static String key(NodeTuple tuple) throws IOException {
        if (tuple.getKeyNode() instanceof ScalarNode scalar) {
            return scalar.getValue();
        }
        throw new IOException("YAML keys must be plain text");
    }
}
