package dev.tkkr.crackauth.forge;

import net.minecraft.network.Connection;
import net.minecraft.network.PacketListener;
import net.minecraft.network.protocol.Packet;
import net.minecraft.server.level.ServerLevel;
import net.minecraft.server.level.ServerPlayer;
import net.minecraft.world.damagesource.DamageSource;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Forge has no JUnit integration that loads Minecraft with mixins applied, so this checks that the methods the shared
 * mixins inject into still exist in Forge's patched Minecraft, with the signatures the mixins expect.
 */
class MixinTargetsTest {
    @Test
    void packetDispatchTargetExists() throws NoSuchMethodException {
        Method method = Connection.class.getDeclaredMethod("genericsFtw", Packet.class, PacketListener.class);
        assertTrue(Modifier.isStatic(method.getModifiers()));
        assertEquals(void.class, method.getReturnType());
    }

    @Test
    void damageTargetExists() throws NoSuchMethodException {
        Method method = ServerPlayer.class.getDeclaredMethod("hurtServer", ServerLevel.class, DamageSource.class,
                float.class);
        assertEquals(boolean.class, method.getReturnType());
    }
}
