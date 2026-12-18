package dev.tkkr.crackauth.minecraft;

import dev.tkkr.crackauth.common.AuthFrame;
import dev.tkkr.crackauth.common.BackendHandshake;
import dev.tkkr.crackauth.common.BackendProtocol;
import dev.tkkr.crackauth.common.NonceCache;
import dev.tkkr.crackauth.common.Secrets;
import dev.tkkr.crackauth.common.Usernames;
import net.minecraft.network.chat.Component;
import net.minecraft.network.protocol.game.ClientboundSetHeldSlotPacket;
import net.minecraft.server.MinecraftServer;
import net.minecraft.server.level.ServerPlayer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.Reader;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;
import java.util.Properties;
import java.util.UUID;

/**
 * Freezes every player with an offline-mode UUID from the moment they join until Velocity's CrackAuth sends a frame
 * saying they logged in. Players with Mojang accounts are never affected. Without a valid secret nobody is ever let
 * through, and locked players are disconnected after the timeout.
 *
 * <p>Each mod loader wires its events and its {@link AuthFrame#CHANNEL} networking to this class. Every method except
 * the constructor runs on the server thread.
 */
public final class CrackAuthBackend {
    private static final Logger LOGGER = LoggerFactory.getLogger("CrackAuth");
    private static final int DEFAULT_TIMEOUT_SECONDS = 300;

    /** Sends raw bytes to the proxy on {@link AuthFrame#CHANNEL} over a player's connection. */
    @FunctionalInterface
    public interface Sender {
        void send(ServerPlayer player, byte[] data);
    }

    private record Connection(ServerPlayer player, BackendHandshake handshake) {}

    private final Map<UUID, Connection> connections = new HashMap<>();
    private final Sender sender;
    private final NonceCache nonces = new NonceCache();
    private final long timeoutMillis;
    private AuthFrame frames;
    private AuthFrame rotation;

    public CrackAuthBackend(Path configDir, Sender sender) {
        this.sender = sender;
        timeoutMillis = loadTimeout(configDir.resolve("crackauth.properties")) * 1000L;
        try {
            frames = new AuthFrame(Secrets.load(configDir.resolve("crackauth-secret.txt")));
            rotation = Secrets.rotationKey(configDir.resolve("crackauth-rotation.txt"));
            if (rotation != null) {
                LOGGER.warn("CrackAuth accepts a second secret. Remove the rotation file after switching the proxy.");
            }
        } catch (IOException | RuntimeException e) {
            frames = null;
            LOGGER.error("CrackAuth can't let offline-mode players in: {} They will stay frozen until they time out.",
                    e.getMessage());
        }
    }

    public static void enabled(String loader) {
        LOGGER.info("CrackAuth backend enabled on {}; offline-mode players stay frozen until they log in on the proxy",
                loader);
    }

    public void joined(ServerPlayer player) {
        UUID id = player.getUUID();
        if (!Usernames.isOfflineId(id)) {
            return;
        }
        Locks.lock(id, new Locks.Lock(player.getX(), player.getY(), player.getZ(), player.getYRot(),
                player.getXRot(), System.currentTimeMillis()));
        // Ask the proxy for this player's state: one already logged in is let through right away.
        connections.put(id, new Connection(player, new BackendHandshake()));
        hello(player);
    }

    private void hello(ServerPlayer player) {
        sender.send(player, BackendProtocol.hello((int) (timeoutMillis / 1000), frames != null));
    }

    public void left(ServerPlayer player) {
        UUID id = player.getUUID();
        Connection owner = connections.get(id);
        if (owner != null && owner.player() == player) {
            connections.remove(id);
            Locks.unlock(id);
        }
    }

    /** Holds a locked player where they respawned, keeping the original deadline. */
    public void respawned(ServerPlayer player) {
        UUID id = player.getUUID();
        connections.computeIfPresent(id, (key, old) -> new Connection(player, old.handshake()));
        Locks.Lock old = Locks.get(id);
        if (old != null) {
            Locks.Lock replacement = new Locks.Lock(player.getX(), player.getY(), player.getZ(),
                    player.getYRot(), player.getXRot(), old.lockedAt);
            replacement.helloCount = old.helloCount;
            replacement.disconnecting = old.disconnecting;
            Locks.lock(id, replacement);
        }
    }

    /** Handles a frame from the proxy. */
    public void receive(ServerPlayer player, byte[] data) {
        UUID id = player.getUUID();
        Connection owner = connections.get(id);
        if (frames == null || owner == null || owner.player() != player) {
            return;
        }
        BackendHandshake handshake = owner.handshake();
        long now = System.currentTimeMillis();
        Locks.Lock lock = Locks.get(id);
        if (lock == null) {
            byte[] ack = handshake.retry(data, now);
            if (ack != null) {
                sender.send(player, ack);
            }
            return;
        }
        if (lock.expired(now, timeoutMillis)) return;
        String refusal = handshake.verify(id, data, now, frames, rotation, nonces);
        if (refusal != null) {
            LOGGER.warn("Refused a CrackAuth frame for {}: {}", player.getGameProfile().name(), refusal);
            return;
        }
        if (Locks.unlock(id)) {
            player.connection.teleport(lock.x, lock.y, lock.z, lock.yaw, lock.pitch);
            resync(player, lock);
            // The proxy hid every command while the player was locked; send them the full tree now.
            player.level().getServer().getCommands().sendCommands(player);
            sender.send(player, BackendProtocol.acknowledgement(data));
            LOGGER.info("{} logged in through CrackAuth", player.getGameProfile().name());
        }
    }

    public void tick(MinecraftServer server) {
        if (Locks.all().isEmpty()) {
            return;
        }
        long now = System.currentTimeMillis();
        for (Map.Entry<UUID, Locks.Lock> entry : Locks.all().entrySet()) {
            ServerPlayer player = server.getPlayerList().getPlayer(entry.getKey());
            Locks.Lock lock = entry.getValue();
            if (player == null) {
                continue;
            }
            // Disconnect is asynchronous. Keep blocking packets and frames until left() removes the lock.
            if (lock.disconnecting) continue;
            if (lock.expired(now, timeoutMillis)) {
                lock.disconnecting = true;
                player.connection.disconnect(Component.literal("You didn't log in in time."));
                continue;
            }
            if (lock.helloCount < 3 && now - lock.lockedAt >= lock.helloCount * 1000L) {
                lock.helloCount++;
                hello(player);
            }
            if (lock.moved) {
                lock.moved = false;
                player.connection.teleport(lock.x, lock.y, lock.z, lock.yaw, lock.pitch);
            }
            if (lock.refused) {
                lock.refused = false;
                resync(player, lock);
            }
        }
    }

    /** Puts a client back in step after the server dropped its actions. */
    private static void resync(ServerPlayer player, Locks.Lock lock) {
        player.inventoryMenu.sendAllDataToRemote();
        if (player.containerMenu != player.inventoryMenu) {
            player.containerMenu.sendAllDataToRemote();
        }
        player.connection.send(new ClientboundSetHeldSlotPacket(player.getInventory().getSelectedSlot()));
        int sequence = lock.sequence;
        if (sequence >= 0) {
            // Acknowledging the sequence makes the client discard the block changes it predicted.
            player.connection.ackBlockChangesUpTo(sequence);
        }
    }

    private static int loadTimeout(Path file) {
        Properties properties = new Properties();
        try {
            if (Files.exists(file)) {
                try (Reader reader = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
                    properties.load(reader);
                }
            } else {
                Files.createDirectories(file.getParent());
                try (Writer writer = Files.newBufferedWriter(file, StandardCharsets.UTF_8)) {
                    writer.write("""
                            # CrackAuth backend settings.
                            # The secret is read from CRACKAUTH_SECRET, else the file CRACKAUTH_SECRET_FILE names,
                            # else crackauth-secret.txt in this folder. It must match the proxy's.

                            # Seconds a player who skipped Mojang authentication may stay frozen before being
                            # disconnected. Keep it longer than the proxy's join.login-timeout-seconds.
                            login-timeout-seconds=%d
                            """.formatted(DEFAULT_TIMEOUT_SECONDS));
                }
            }
        } catch (IOException e) {
            LOGGER.warn("Couldn't read {}: {}; using defaults", file, e.getMessage());
        }
        String value = properties.getProperty("login-timeout-seconds", Integer.toString(DEFAULT_TIMEOUT_SECONDS)).strip();
        try {
            int seconds = Integer.parseInt(value);
            if (seconds >= 10 && seconds <= 3600) {
                return seconds;
            }
        } catch (NumberFormatException ignored) {
            // Fall through to the warning.
        }
        LOGGER.warn("login-timeout-seconds must be a whole number from 10 to 3600; using {}", DEFAULT_TIMEOUT_SECONDS);
        return DEFAULT_TIMEOUT_SECONDS;
    }
}
