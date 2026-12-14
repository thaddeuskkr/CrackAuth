package dev.tkkr.crackauth.neoforge;

import dev.tkkr.crackauth.minecraft.AuthPayload;
import dev.tkkr.crackauth.minecraft.CrackAuthBackend;
import net.minecraft.network.protocol.common.ClientboundCustomPayloadPacket;
import net.minecraft.server.level.ServerPlayer;
import net.neoforged.api.distmarker.Dist;
import net.neoforged.bus.api.IEventBus;
import net.neoforged.fml.common.Mod;
import net.neoforged.fml.loading.FMLPaths;
import net.neoforged.neoforge.common.NeoForge;
import net.neoforged.neoforge.event.entity.player.PlayerEvent;
import net.neoforged.neoforge.event.tick.ServerTickEvent;
import net.neoforged.neoforge.network.event.RegisterPayloadHandlersEvent;

/** Connects {@link CrackAuthBackend} to NeoForge's events and networking. */
@Mod(value = "crackauth", dist = Dist.DEDICATED_SERVER)
public final class CrackAuthNeoForge {
    public CrackAuthNeoForge(IEventBus modBus) {
        // NeoForge only reads the channel on a vanilla connection if it is optional; the proxy, not the client, uses it.
        // A connection's send() refuses channels the client didn't register, so the backend writes straight to the
        // connection instead.
        CrackAuthBackend backend = new CrackAuthBackend(FMLPaths.CONFIGDIR.get(), (player, data) -> player.connection
                .getConnection().send(new ClientboundCustomPayloadPacket(new AuthPayload(data))));

        modBus.addListener((RegisterPayloadHandlersEvent event) -> event.registrar("1").optional()
                .playBidirectional(AuthPayload.TYPE, AuthPayload.CODEC, (payload, context) -> {
                    if (context.player() instanceof ServerPlayer player) {
                        backend.receive(player, payload.data());
                    }
                }));
        NeoForge.EVENT_BUS.addListener((PlayerEvent.PlayerLoggedInEvent event) -> {
            if (event.getEntity() instanceof ServerPlayer player) {
                backend.joined(player);
            }
        });
        NeoForge.EVENT_BUS.addListener((PlayerEvent.PlayerLoggedOutEvent event) -> {
            if (event.getEntity() instanceof ServerPlayer player) {
                backend.left(player);
            }
        });
        NeoForge.EVENT_BUS.addListener((PlayerEvent.PlayerRespawnEvent event) -> {
            if (event.getEntity() instanceof ServerPlayer player) {
                backend.respawned(player);
            }
        });
        NeoForge.EVENT_BUS.addListener((ServerTickEvent.Post event) -> backend.tick(event.getServer()));
        CrackAuthBackend.enabled("NeoForge");
    }
}
