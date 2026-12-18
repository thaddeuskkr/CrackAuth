package dev.tkkr.crackauth.velocity;

import dev.tkkr.crackauth.common.AuthFrame;
import dev.tkkr.crackauth.velocity.config.Settings;
import dev.tkkr.crackauth.velocity.storage.StoreException;
import net.kyori.adventure.text.Component;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

/** Runs on a command worker. Minecraft pings measure reachability only, never mod installation. */
public final class Diagnostics {
    private Diagnostics() {
    }

    public static List<Component> report(CrackAuthPlugin plugin, boolean doctor) {
        Settings config = plugin.settings();
        Messages messages = plugin.messages();
        List<Component> lines = new ArrayList<>();
        Map<String, CompletableFuture<Boolean>> pings = new LinkedHashMap<>();
        List<String> servers = new ArrayList<>(config.servers());
        servers.addAll(config.limboServers());
        for (String name : servers) {
            var registered = plugin.proxy().getServer(name);
            if (registered.isEmpty()) {
                lines.add(messages.render("health.unknown-server", Map.of("server", name)));
            } else if (doctor) {
                pings.put(name, registered.get().ping().orTimeout(3, TimeUnit.SECONDS)
                        .handle((ping, failure) -> failure == null && ping != null));
            }
        }

        var probe = doctor && plugin.webRunning() && config.web().enabled() ? plugin.website().probe() : null;
        long started = System.nanoTime();
        boolean database;
        try {
            database = plugin.store().healthy();
        } catch (StoreException e) {
            database = false;
        }
        long elapsed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
        if (doctor) {
            if (plugin.store().migrated()) {
                lines.add(messages.render("health.latency", Map.of("ms", Long.toString(elapsed))));
            }
            plugin.store().pool().ifPresent(pool -> lines.add(messages.render("health.pool", Map.of(
                    "active", Integer.toString(pool.active()), "idle", Integer.toString(pool.idle()),
                    "waiting", Integer.toString(pool.waiting()), "max", Integer.toString(pool.maximum())))));
            for (String alias : List.of("login", "crackauth", "cauth")) {
                var meta = plugin.proxy().getCommandManager().getCommandMeta(alias);
                if (meta == null || meta.getPlugin() != plugin) {
                    lines.add(messages.render("health.command-conflict", Map.of("command", alias)));
                }
            }
            for (String id : List.of("authme", "authmevelocity", "limboauth", "openlogin", "fastlogin", "nlogin")) {
                if (plugin.proxy().getPluginManager().isLoaded(id)) {
                    lines.add(messages.render("health.auth-plugin", Map.of("plugin", id)));
                }
            }
            if (probe != null) {
                lines.add(messages.render("health.probe-" + probe.join().name().toLowerCase(Locale.ROOT),
                        Map.of("header", config.web().clientAddressHeader())));
            }
        }
        lines.add(messages.render(database ? "health.database" : "health.database-error"));
        lines.add(messages.render(plugin.bridge() == null ? "health.secret-error" : "health.protocol",
                Map.of("version", Integer.toString(AuthFrame.VERSION))));
        lines.add(messages.render(plugin.webRunning() ? "health.website"
                : config.web().enabled() ? "health.website-error" : "health.website-off"));
        if (plugin.webRunning() != config.web().enabled()) {
            lines.add(messages.render("health.restart-web"));
        }
        if (!plugin.proxy().getConfiguration().isOnlineMode()) {
            lines.add(messages.render("health.offline"));
        }
        if (!plugin.ready() || !database) {
            lines.add(messages.render("health.unavailable"));
        }
        if (doctor && config.web().enabled() && !config.web().secure()) {
            lines.add(messages.render("health.http"));
        }
        for (String name : servers) {
            if (plugin.proxy().getServer(name).isEmpty()) {
                continue;
            }
            Map<String, String> server = Map.of("server", name);
            if (pings.containsKey(name)) {
                lines.add(messages.render(pings.get(name).join() ? "health.ping" : "health.ping-error", server));
            }
            if (config.limboServer(name)) {
                lines.add(messages.render("health.limbo", server));
                continue;
            }
            if (doctor && plugin.bridge() != null) {
                var totals = plugin.bridge().totals(name);
                lines.add(messages.render("health.totals", Map.of("server", name,
                        "confirmed", Long.toString(totals.confirmed()), "failed", Long.toString(totals.failed()))));
            }
            var last = plugin.bridge() == null ? null : plugin.bridge().last(name);
            if (last == null) {
                lines.add(messages.render("health.unseen", server));
                continue;
            }
            lines.addAll(describe(messages, name, last, doctor, config.join().loginTimeout().toSeconds()));
        }
        return lines;
    }

    static List<Component> describe(Messages messages, String name, BackendBridge.Observation last,
                                    boolean doctor, long loginTimeout) {
        List<Component> lines = new ArrayList<>();
        long age = Math.max(0, (System.currentTimeMillis() - last.time()) / 1000);
        var hello = last.hello();
        var values = Map.of("server", name, "age", Long.toString(age),
                "version", Integer.toString(hello == null ? 0 : hello.version()));
        lines.add(messages.render("health." + last.state().name().toLowerCase(Locale.ROOT), values));
        if (doctor && hello != null) {
            if (hello.version() == 0) {
                lines.add(messages.render("health.legacy", values));
            } else if (hello.compatible() && hello.timeoutSeconds() <= loginTimeout) {
                lines.add(messages.render("health.timeout", Map.of("server", name, "seconds", Long.toString(loginTimeout))));
            }
        }
        return lines;
    }
}
