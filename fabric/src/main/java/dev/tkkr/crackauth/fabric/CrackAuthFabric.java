package dev.tkkr.crackauth.fabric;

import dev.tkkr.crackauth.minecraft.AuthPayload;
import dev.tkkr.crackauth.minecraft.CrackAuthBackend;
import net.fabricmc.api.DedicatedServerModInitializer;
import net.fabricmc.fabric.api.entity.event.v1.ServerPlayerEvents;
import net.fabricmc.fabric.api.event.lifecycle.v1.ServerTickEvents;
import net.fabricmc.fabric.api.networking.v1.PayloadTypeRegistry;
import net.fabricmc.fabric.api.networking.v1.ServerPlayConnectionEvents;
import net.fabricmc.fabric.api.networking.v1.ServerPlayNetworking;
import net.fabricmc.loader.api.FabricLoader;

/** Connects {@link CrackAuthBackend} to Fabric's events and networking. */
public final class CrackAuthFabric implements DedicatedServerModInitializer {
    @Override
    public void onInitializeServer() {
        CrackAuthBackend backend = new CrackAuthBackend(FabricLoader.getInstance().getConfigDir(),
                (player, data) -> ServerPlayNetworking.send(player, new AuthPayload(data)));

        PayloadTypeRegistry.serverboundPlay().register(AuthPayload.TYPE, AuthPayload.CODEC);
        PayloadTypeRegistry.clientboundPlay().register(AuthPayload.TYPE, AuthPayload.CODEC);
        ServerPlayNetworking.registerGlobalReceiver(AuthPayload.TYPE,
                (payload, context) -> backend.receive(context.player(), payload.data()));
        ServerPlayConnectionEvents.JOIN.register((handler, sender, server) -> backend.joined(handler.getPlayer()));
        ServerPlayConnectionEvents.DISCONNECT.register((handler, server) -> backend.left(handler.getPlayer()));
        ServerPlayerEvents.AFTER_RESPAWN.register((oldPlayer, newPlayer, alive) -> backend.respawned(newPlayer));
        ServerTickEvents.END_SERVER_TICK.register(backend::tick);
        CrackAuthBackend.enabled("Fabric");
    }
}
