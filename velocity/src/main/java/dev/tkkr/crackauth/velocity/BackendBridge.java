package dev.tkkr.crackauth.velocity;

import com.velocitypowered.api.proxy.ServerConnection;
import com.velocitypowered.api.proxy.messages.MinecraftChannelIdentifier;
import dev.tkkr.crackauth.common.AuthFrame;
import dev.tkkr.crackauth.common.BackendProtocol;

import java.time.Duration;
import java.util.Collections;
import java.util.Locale;
import java.util.Map;
import java.util.WeakHashMap;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Tells the cracked backend that a player has logged in, with a frame only Velocity can create. The backend keeps
 * offline-mode players frozen until it receives one.
 */
final class BackendBridge {
    static final MinecraftChannelIdentifier CHANNEL = MinecraftChannelIdentifier.from(AuthFrame.CHANNEL);

    record Observation(BackendLink.State state, BackendProtocol.Hello hello, long time) {}

    // A failed switch may never fire PostConnect. Don't retain abandoned connections.
    private final Map<ServerConnection, BackendLink> links = Collections.synchronizedMap(new WeakHashMap<>());
    private final Map<String, Observation> observations = new ConcurrentHashMap<>();
    record Totals(long confirmed, long failed) {}
    private final Map<String, Totals> totals = new ConcurrentHashMap<>();

    Totals totals(String server) {
        return totals.getOrDefault(server.toLowerCase(Locale.ROOT), new Totals(0, 0));
    }

    private final AuthFrame frames;
    private final CrackAuthPlugin plugin;
    private final FrameDelivery<ServerConnection> delivery;

    BackendBridge(CrackAuthPlugin plugin, AuthFrame frames) {
        this.plugin = plugin;
        this.frames = frames;
        delivery = new FrameDelivery<>(
                retry -> plugin.proxy().getScheduler().buildTask(plugin, retry).delay(Duration.ofSeconds(1)).schedule(),
                connection -> current(connection) && !plugin.locked(connection.getPlayer()),
                (connection, frame) -> connection.sendPluginMessage(CHANNEL, frame),
                connection -> timeout(connection, BackendLink.State.SENT));
    }

    private BackendLink link(ServerConnection connection) {
        return links.computeIfAbsent(connection, ignored -> new BackendLink());
    }

    Observation last(String server) {
        return observations.get(server.toLowerCase(Locale.ROOT));
    }

    private void observe(ServerConnection connection, BackendLink link) {
        String name = connection.getServerInfo().getName().toLowerCase(Locale.ROOT);
        observations.put(name, new Observation(link.state(), link.hello(), System.currentTimeMillis()));
    }

    private void count(ServerConnection connection, boolean success) {
        String name = connection.getServerInfo().getName().toLowerCase(Locale.ROOT);
        totals.merge(name, new Totals(success ? 1 : 0, success ? 0 : 1),
                (a, b) -> new Totals(a.confirmed + b.confirmed, a.failed + b.failed));
    }

    void connected(ServerConnection connection) {
        if (!current(connection)) {
            return;
        }
        BackendLink link = link(connection);
        link.connected();
        plugin.proxy().getScheduler().buildTask(plugin, () -> timeout(connection, BackendLink.State.WAITING))
                .delay(Duration.ofSeconds(5)).schedule();
        sendAuthenticated(connection);
    }

    void receive(ServerConnection connection, byte[] data) {
        if (!managed(connection)) {
            return;
        }
        BackendLink link = link(connection);
        if (link.acknowledge(data)) {
            count(connection, true);
            delivery.acknowledge(connection);
            observe(connection, link);
            return;
        }
        BackendProtocol.Hello hello = BackendProtocol.parse(data);
        if (hello != null && link.hello(hello)) {
            if (!hello.compatible() || !hello.configured()) count(connection, false);
            observe(connection, link);
            sendAuthenticated(connection);
        }
    }

    void sendAuthenticated(ServerConnection connection) {
        if (!current(connection)) {
            return;
        }
        BackendLink link = link(connection);
        if (link.state() == BackendLink.State.INCOMPATIBLE || link.state() == BackendLink.State.UNCONFIGURED) {
            disconnect(connection, link);
            return;
        }
        if (link.state() != BackendLink.State.READY || plugin.locked(connection.getPlayer())) {
            return;
        }
        byte[] frame = frames.encode(AuthFrame.Type.AUTHENTICATED, connection.getPlayer().getUniqueId(),
                System.currentTimeMillis());
        if (link.begin(frame)) {
            observe(connection, link);
            delivery.start(connection, frame);
        }
    }

    private void timeout(ServerConnection connection, BackendLink.State expected) {
        if (!current(connection)) {
            return;
        }
        BackendLink link = link(connection);
        if (link.timeout(expected)) {
            count(connection, false);
            observe(connection, link);
            disconnect(connection, link);
        }
    }

    private void disconnect(ServerConnection connection, BackendLink link) {
        String server = connection.getServerInfo().getName();
        plugin.logger().warn("CrackAuth handshake with {} failed ({}). Run /crackauth doctor", server, link.state());
        connection.getPlayer().disconnect(plugin.messages().render("disconnect.backend", Map.of("server", server)));
    }

    private boolean current(ServerConnection connection) {
        return managed(connection) && connection.getPlayer().getCurrentServer().orElse(null) == connection;
    }

    private boolean managed(ServerConnection connection) {
        var player = connection.getPlayer();
        return player.isActive() && plugin.cracked(player)
                && plugin.settings().crackedServer(connection.getServerInfo().getName());
    }
}
