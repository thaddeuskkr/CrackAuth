package dev.tkkr.crackauth.fabric.mixin;

import dev.tkkr.crackauth.fabric.Locks;
import net.minecraft.server.level.ServerPlayer;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfoReturnable;

/** A locked player can't act, so they can't be hurt either: nothing can kill them while they type their password. */
@Mixin(ServerPlayer.class)
public abstract class LockedDamageMixin {
    @Inject(method = "hurtServer", at = @At("HEAD"), cancellable = true)
    private void crackauth$protectLocked(CallbackInfoReturnable<Boolean> info) {
        if (Locks.locked(((ServerPlayer) (Object) this).getUUID())) {
            info.setReturnValue(false);
        }
    }
}
