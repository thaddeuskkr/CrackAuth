package dev.tkkr.crackauth.minecraft;

import dev.tkkr.crackauth.common.AuthFrame;
import net.minecraft.network.protocol.Packet;
import net.minecraft.network.protocol.common.ServerboundClientInformationPacket;
import net.minecraft.network.protocol.common.ServerboundCustomPayloadPacket;
import net.minecraft.network.protocol.common.ServerboundKeepAlivePacket;
import net.minecraft.network.protocol.common.ServerboundPongPacket;
import net.minecraft.network.protocol.common.ServerboundResourcePackPacket;
import net.minecraft.network.protocol.cookie.ServerboundCookieResponsePacket;
import net.minecraft.network.protocol.game.ServerboundAcceptTeleportationPacket;
import net.minecraft.network.protocol.game.ServerboundChatAckPacket;
import net.minecraft.network.protocol.game.ServerboundChatSessionUpdatePacket;
import net.minecraft.network.protocol.game.ServerboundChunkBatchReceivedPacket;
import net.minecraft.network.protocol.game.ServerboundClientCommandPacket;
import net.minecraft.network.protocol.game.ServerboundClientTickEndPacket;
import net.minecraft.network.protocol.game.ServerboundConfigurationAcknowledgedPacket;
import net.minecraft.network.protocol.game.ServerboundContainerClosePacket;
import net.minecraft.network.protocol.game.ServerboundMovePlayerPacket;
import net.minecraft.network.protocol.game.ServerboundMoveVehiclePacket;
import net.minecraft.network.protocol.game.ServerboundPlayerInputPacket;
import net.minecraft.network.protocol.game.ServerboundPlayerLoadedPacket;
import net.minecraft.network.protocol.ping.ServerboundPingRequestPacket;

import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.util.Set;
import java.util.UUID;

/**
 * What a locked player's client may still send: only what keeps the connection alive and the client in step with the
 * server. Everything else, including packets added in future Minecraft versions, is dropped.
 */
public final class LockedPackets {
    private static final Set<Class<?>> ALLOWED = Set.of(
            ServerboundKeepAlivePacket.class,
            ServerboundPongPacket.class,
            ServerboundPingRequestPacket.class,
            ServerboundAcceptTeleportationPacket.class,
            ServerboundClientInformationPacket.class,
            ServerboundResourcePackPacket.class,
            ServerboundCookieResponsePacket.class,
            ServerboundChunkBatchReceivedPacket.class,
            ServerboundPlayerLoadedPacket.class,
            ServerboundClientTickEndPacket.class,
            ServerboundConfigurationAcknowledgedPacket.class,
            ServerboundContainerClosePacket.class,
            // Chat signing state; neither sends nor shows anything.
            ServerboundChatAckPacket.class,
            ServerboundChatSessionUpdatePacket.class);

    /** Custom payload channels a locked client may use: the proxy's frames and the channel handshake. */
    private static final Set<String> ALLOWED_CHANNELS = Set.of(AuthFrame.CHANNEL, "minecraft:brand",
            "minecraft:register", "minecraft:unregister", "c:register", "c:version");

    private static final ClassValue<MethodHandle> SEQUENCE = new ClassValue<>() {
        @Override
        protected MethodHandle computeValue(Class<?> type) {
            // Called getSequence() in older versions and sequence() since some packets became records.
            for (String name : new String[]{"getSequence", "sequence"}) {
                try {
                    return MethodHandles.publicLookup().findVirtual(type, name, MethodType.methodType(int.class));
                } catch (ReflectiveOperationException ignored) {
                    // Try the next name.
                }
            }
            return null;
        }
    };

    private LockedPackets() {
    }

    /**
     * Decides what happens to a packet from a locked player. Runs on the network thread, before the packet is handed
     * to the server thread, and returns whether to drop it.
     */
    public static boolean drop(UUID player, Packet<?> packet) {
        if (ALLOWED.contains(packet.getClass())) {
            return false;
        }
        if (packet instanceof ServerboundCustomPayloadPacket payload) {
            return !ALLOWED_CHANNELS.contains(payload.payload().type().id().toString());
        }
        if (packet instanceof ServerboundClientCommandPacket command
                && command.getAction() == ServerboundClientCommandPacket.Action.PERFORM_RESPAWN) {
            // A player who logged out dead must be able to leave the death screen; they stay locked where they respawn.
            return false;
        }
        if (packet instanceof ServerboundMovePlayerPacket || packet instanceof ServerboundMoveVehiclePacket
                || packet instanceof ServerboundPlayerInputPacket) {
            Locks.moved(player);
        } else {
            Locks.refused(player, sequence(packet));
        }
        return true;
    }

    /** The block-change sequence number a dropped packet carried, or -1 when it carried none. */
    private static int sequence(Packet<?> packet) {
        MethodHandle handle = SEQUENCE.get(packet.getClass());
        if (handle == null) {
            return -1;
        }
        try {
            return (int) handle.invoke(packet);
        } catch (Throwable e) {
            return -1;
        }
    }
}
