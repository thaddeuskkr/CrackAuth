package dev.tkkr.crackauth.minecraft.mixin;

import dev.tkkr.crackauth.minecraft.Locks;
import net.minecraft.server.level.ServerPlayer;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfoReturnable;

/** A locked player can't act, so they can't be hurt either: nothing can kill them while they type their password. */
@Mixin(value = ServerPlayer.class, remap = false)
public abstract class LockedDamageMixin {
    @Inject(method = "hurtServer", at = @At("HEAD"), cancellable = true, remap = false)
    private void crackauth$protectLocked(CallbackInfoReturnable<Boolean> info) {
        if (Locks.locked(((ServerPlayer) (Object) this).getUUID())) {
            info.setReturnValue(false);
        }
    }
}
