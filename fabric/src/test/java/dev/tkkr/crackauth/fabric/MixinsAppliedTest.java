package dev.tkkr.crackauth.fabric;

import net.minecraft.server.level.ServerPlayer;
import net.minecraft.network.Connection;
import net.minecraft.network.protocol.common.ServerboundKeepAlivePacket;
import net.minecraft.network.protocol.game.ServerboundClientCommandPacket;
import net.minecraft.network.protocol.game.ServerboundSetCarriedItemPacket;
import net.minecraft.network.protocol.game.ServerboundRenameItemPacket;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Method;
import java.util.Arrays;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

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

    @Test
    void lockedPlayersMayOnlySendWhatKeepsThemConnected() {
        UUID player = UUID.randomUUID();
        Locks.lock(player, new Locks.Lock(0, 0, 0, 0, 0, 0));
        assertFalse(LockedPackets.drop(player, new ServerboundKeepAlivePacket(1)));
        assertFalse(LockedPackets.drop(player,
                new ServerboundClientCommandPacket(ServerboundClientCommandPacket.Action.PERFORM_RESPAWN)));

        assertTrue(LockedPackets.drop(player,
                new ServerboundClientCommandPacket(ServerboundClientCommandPacket.Action.REQUEST_STATS)));
        assertTrue(LockedPackets.drop(player, new ServerboundRenameItemPacket("x")));
        assertTrue(LockedPackets.drop(player, new ServerboundSetCarriedItemPacket(3)));
        assertTrue(Locks.get(player).refused);
        Locks.unlock(player);
    }

    @Test
    void locksTrackPlayers() {
        UUID player = UUID.randomUUID();
        assertFalse(Locks.locked(player));

        Locks.lock(player, new Locks.Lock(1, 2, 3, 0, 0, 0));
        Locks.moved(player);
        assertTrue(Locks.locked(player));
        assertTrue(Locks.get(player).moved);
        assertTrue(Locks.unlock(player));
        assertFalse(Locks.locked(player));
        assertFalse(Locks.unlock(player));
    }
}
