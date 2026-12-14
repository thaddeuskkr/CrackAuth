package dev.tkkr.crackauth.velocity;

import com.velocitypowered.api.proxy.Player;
import com.velocitypowered.api.proxy.ServerConnection;
import com.velocitypowered.api.proxy.messages.MinecraftChannelIdentifier;
import dev.tkkr.crackauth.common.AuthFrame;

/**
 * Tells the cracked backend that a player has logged in, with a frame only Velocity can create. The backend keeps
 * offline-mode players frozen until it receives one.
 */
final class BackendBridge {
    static final MinecraftChannelIdentifier CHANNEL = MinecraftChannelIdentifier.from(AuthFrame.CHANNEL);

    private final AuthFrame frames;

    BackendBridge(AuthFrame frames) {
        this.frames = frames;
    }

    /** Sends the frame over the player's current backend connection, returning whether it was sent. */
    boolean sendAuthenticated(Player player) {
        return player.getCurrentServer().map(this::sendAuthenticated).orElse(false);
    }

    /**
     * Sends the frame over one backend connection. Used to answer a backend that asked, since while a player switches
     * servers the connection that asked may not be their current one yet.
     */
    boolean sendAuthenticated(ServerConnection connection) {
        byte[] frame = frames.encode(AuthFrame.Type.AUTHENTICATED, connection.getPlayer().getUniqueId(),
                System.currentTimeMillis());
        return connection.sendPluginMessage(CHANNEL, frame);
    }
}
