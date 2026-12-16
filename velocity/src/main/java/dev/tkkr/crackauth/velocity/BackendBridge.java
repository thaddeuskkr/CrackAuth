package dev.tkkr.crackauth.velocity;

import com.velocitypowered.api.proxy.ServerConnection;
import com.velocitypowered.api.proxy.messages.MinecraftChannelIdentifier;
import dev.tkkr.crackauth.common.AuthFrame;

import java.time.Duration;

/**
 * Tells the cracked backend that a player has logged in, with a frame only Velocity can create. The backend keeps
 * offline-mode players frozen until it receives one.
 */
final class BackendBridge {
    static final MinecraftChannelIdentifier CHANNEL = MinecraftChannelIdentifier.from(AuthFrame.CHANNEL);

    private final AuthFrame frames;
    private final CrackAuthPlugin plugin;
    private final FrameDelivery<ServerConnection> delivery;

    BackendBridge(CrackAuthPlugin plugin, AuthFrame frames) {
        this.plugin = plugin;
        this.frames = frames;
        delivery = new FrameDelivery<>(
                retry -> plugin.proxy().getScheduler().buildTask(plugin, retry).delay(Duration.ofSeconds(1)).schedule(),
                connection -> eligible(connection) && connection.getPlayer().getCurrentServer().orElse(null) == connection,
                (connection, frame) -> connection.sendPluginMessage(CHANNEL, frame),
                connection -> plugin.logger().warn("No CrackAuth acknowledgement from {} for {}. " +
                                "Check mod version, secret and clocks",
                        connection.getServerInfo().getName(), connection.getPlayer().getUsername()));
    }

    /** Acknowledgements can stop retries on this connection only. They never authenticate a player. */
    void receive(ServerConnection connection, byte[] data) {
        if (data.length != 1) {
            return;
        }
        if (data[0] == AuthFrame.ACK) {
            delivery.acknowledge(connection);
        } else if (data[0] == AuthFrame.HELLO) {
            sendAuthenticated(connection);
        }
    }

    void sendAuthenticated(ServerConnection connection) {
        if (!eligible(connection)) {
            return;
        }
        byte[] frame = frames.encode(AuthFrame.Type.AUTHENTICATED, connection.getPlayer().getUniqueId(),
                System.currentTimeMillis());
        delivery.start(connection, frame);
    }

    private boolean eligible(ServerConnection connection) {
        var player = connection.getPlayer();
        return player.isActive() && plugin.cracked(player) && !plugin.locked(player)
                && plugin.settings().crackedServer(connection.getServerInfo().getName());
    }
}
