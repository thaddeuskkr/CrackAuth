package dev.tkkr.crackauth.minecraft.mixin;

import dev.tkkr.crackauth.minecraft.LockedPackets;
import dev.tkkr.crackauth.minecraft.Locks;
import net.minecraft.network.Connection;
import net.minecraft.network.PacketListener;
import net.minecraft.network.protocol.Packet;
import net.minecraft.server.network.ServerGamePacketListenerImpl;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;

/**
 * Every packet a client sends passes through {@code genericsFtw} on the network thread before any handler sees it.
 * For a locked player, everything not on {@link LockedPackets}'s short allowlist is dropped here, so no handler runs.
 */
@Mixin(value = Connection.class, remap = false)
public abstract class LockedConnectionMixin {
    @Inject(method = "genericsFtw", at = @At("HEAD"), cancellable = true, remap = false)
    private static void crackauth$dropLocked(Packet<?> packet, PacketListener listener, CallbackInfo info) {
        if (listener instanceof ServerGamePacketListenerImpl game && Locks.locked(game.player.getUUID())
                && LockedPackets.drop(game.player.getUUID(), packet)) {
            info.cancel();
        }
    }
}
