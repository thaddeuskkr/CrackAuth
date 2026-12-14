package dev.tkkr.crackauth.fabric;

import net.minecraft.network.Connection;
import net.minecraft.server.level.ServerPlayer;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Method;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Runs under Fabric Loader's JUnit integration, which loads Minecraft through Knot with mixins applied, so a mixin
 * whose target vanished in this Minecraft version fails here instead of on a live server.
 */
class MixinsAppliedTest {
    private static long injected(Class<?> type, String handler) {
        return Arrays.stream(type.getDeclaredMethods()).map(Method::getName)
                .filter(name -> name.contains(handler)).count();
    }

    @Test
    void packetDispatchIsGuarded() {
        assertEquals(1, injected(Connection.class, "crackauth$dropLocked"));
    }

    @Test
    void damageIsGuarded() {
        assertEquals(1, injected(ServerPlayer.class, "crackauth$protectLocked"));
    }
}
