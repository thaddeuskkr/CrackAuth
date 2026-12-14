package dev.tkkr.crackauth.fabric;

import dev.tkkr.crackauth.common.AuthFrame;
import dev.tkkr.crackauth.common.NonceCache;
import dev.tkkr.crackauth.common.Secrets;
import dev.tkkr.crackauth.common.Usernames;
import net.fabricmc.api.DedicatedServerModInitializer;
import net.fabricmc.fabric.api.entity.event.v1.ServerPlayerEvents;
import net.fabricmc.fabric.api.event.lifecycle.v1.ServerTickEvents;
import net.fabricmc.fabric.api.networking.v1.PayloadTypeRegistry;
import net.fabricmc.fabric.api.networking.v1.ServerPlayConnectionEvents;
import net.fabricmc.fabric.api.networking.v1.ServerPlayNetworking;
import net.fabricmc.loader.api.FabricLoader;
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
import java.util.Map;
import java.util.Properties;
import java.util.UUID;

/**
 * Freezes every player with an offline-mode UUID from the moment they join until Velocity's CrackAuth sends a frame
 * saying they logged in. Players with Mojang accounts are never affected. Without a valid secret nobody is ever let
 * through, and locked players are disconnected after the timeout.
 */
public final class CrackAuthFabric implements DedicatedServerModInitializer {
    private static final Logger LOGGER = LoggerFactory.getLogger("CrackAuth");
    private static final int DEFAULT_TIMEOUT_SECONDS = 300;

    private AuthFrame frames;
    private final NonceCache nonces = new NonceCache();
    private long timeoutMillis = DEFAULT_TIMEOUT_SECONDS * 1000L;

    @Override
    public void onInitializeServer() {
        Path config = FabricLoader.getInstance().getConfigDir();
        timeoutMillis = loadTimeout(config.resolve("crackauth.properties")) * 1000L;
        try {
            frames = new AuthFrame(Secrets.load(config.resolve("crackauth-secret.txt")));
        } catch (IOException | RuntimeException e) {
            LOGGER.error("CrackAuth can't let offline-mode players in: {} They will stay frozen until they time out.",
                    e.getMessage());
        }

        PayloadTypeRegistry.serverboundPlay().register(AuthPayload.TYPE, AuthPayload.CODEC);
        PayloadTypeRegistry.clientboundPlay().register(AuthPayload.TYPE, AuthPayload.CODEC);
        ServerPlayNetworking.registerGlobalReceiver(AuthPayload.TYPE,
                (payload, context) -> receive(context.player(), payload.data()));
        ServerPlayConnectionEvents.JOIN.register((handler, sender, server) -> joined(handler.getPlayer()));
        ServerPlayConnectionEvents.DISCONNECT.register((handler, server) -> Locks.unlock(handler.getPlayer().getUUID()));
        ServerPlayerEvents.AFTER_RESPAWN.register((oldPlayer, newPlayer, alive) -> {
            Locks.Lock old = Locks.get(newPlayer.getUUID());
            if (old != null) {
                // Hold them where they respawned, keeping the original deadline.
                Locks.lock(newPlayer.getUUID(), new Locks.Lock(newPlayer.getX(), newPlayer.getY(), newPlayer.getZ(),
                        newPlayer.getYRot(), newPlayer.getXRot(), old.lockedAt));
            }
        });
        ServerTickEvents.END_SERVER_TICK.register(this::tick);
        LOGGER.info("CrackAuth backend enabled; offline-mode players stay frozen until they log in on the proxy");
    }

    private void joined(ServerPlayer player) {
        UUID id = player.getUUID();
        if (!Usernames.isOfflineId(id)) {
            return;
        }
        Locks.lock(id, new Locks.Lock(player.getX(), player.getY(), player.getZ(), player.getYRot(),
                player.getXRot(), System.currentTimeMillis()));
        // Ask the proxy for this player's state: one already logged in is let through right away.
        ServerPlayNetworking.send(player, new AuthPayload(new byte[]{AuthPayload.HELLO}));
    }

    /** Handles a frame from the proxy. Runs on the server thread. */
    private void receive(ServerPlayer player, byte[] data) {
        if (frames == null || !Locks.locked(player.getUUID())) {
            return;
        }
        long now = System.currentTimeMillis();
        AuthFrame.Result result = frames.verify(data, player.getUUID(), now);
        if (result.frame() == null) {
            LOGGER.warn("Refused a CrackAuth frame for {}: {}", player.getGameProfile().name(), result.refusal());
            return;
        }
        if (!nonces.accept(result.frame().nonce(), now)) {
            LOGGER.warn("Refused a replayed CrackAuth frame for {}", player.getGameProfile().name());
            return;
        }
        Locks.Lock lock = Locks.get(player.getUUID());
        if (Locks.unlock(player.getUUID())) {
            if (lock != null) {
                player.connection.teleport(lock.x, lock.y, lock.z, lock.yaw, lock.pitch);
                resync(player, lock);
            }
            // The proxy hid every command while the player was locked; send them the full tree now.
            player.level().getServer().getCommands().sendCommands(player);
            LOGGER.info("{} logged in through CrackAuth", player.getGameProfile().name());
        }
    }

    private void tick(MinecraftServer server) {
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
            if (now - lock.lockedAt > timeoutMillis) {
                Locks.unlock(entry.getKey());
                player.connection.disconnect(Component.literal("You didn't log in in time."));
                continue;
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
        player.containerMenu.sendAllDataToRemote();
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
