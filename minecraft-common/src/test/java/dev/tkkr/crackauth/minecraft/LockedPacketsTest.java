package dev.tkkr.crackauth.minecraft;

import net.minecraft.network.protocol.common.ServerboundKeepAlivePacket;
import net.minecraft.network.protocol.game.ServerboundClientCommandPacket;
import net.minecraft.network.protocol.game.ServerboundRenameItemPacket;
import net.minecraft.network.protocol.game.ServerboundSetCarriedItemPacket;
import org.junit.jupiter.api.Test;

import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Runs on every loader against that target's Minecraft classes. */
class LockedPacketsTest {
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
    void timeoutDoesNotOpenThePacketGateWhileDisconnecting() {
        UUID player = UUID.randomUUID();
        Locks.Lock lock = new Locks.Lock(0, 0, 0, 0, 0, 100);
        Locks.lock(player, lock);
        try {
            assertFalse(lock.expired(1099, 1000));
            assertTrue(lock.expired(1100, 1000));
            lock.disconnecting = true;
            assertTrue(lock.expired(1099, 1000));
            assertTrue(LockedPackets.drop(player, new ServerboundSetCarriedItemPacket(3)));
        } finally {
            Locks.unlock(player);
        }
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
