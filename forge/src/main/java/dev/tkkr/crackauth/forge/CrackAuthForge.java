package dev.tkkr.crackauth.forge;

import dev.tkkr.crackauth.common.AuthFrame;
import dev.tkkr.crackauth.minecraft.CrackAuthBackend;
import net.minecraft.network.FriendlyByteBuf;
import net.minecraft.network.protocol.common.ClientboundCustomPayloadPacket;
import net.minecraft.resources.Identifier;
import net.minecraft.server.level.ServerPlayer;
import net.minecraftforge.api.distmarker.Dist;
import net.minecraftforge.event.TickEvent;
import net.minecraftforge.event.entity.player.PlayerEvent;
import net.minecraftforge.event.network.CustomPayloadEvent;
import net.minecraftforge.fml.common.Mod;
import net.minecraftforge.fml.loading.FMLEnvironment;
import net.minecraftforge.fml.loading.FMLPaths;
import net.minecraftforge.network.ChannelBuilder;
import net.minecraftforge.network.ForgePayload;

/** Connects {@link CrackAuthBackend} to Forge's events and networking. */
@Mod("crackauth")
public final class CrackAuthForge {
    private static final Identifier CHANNEL = Identifier.parse(AuthFrame.CHANNEL);

    public CrackAuthForge() {
        if (FMLEnvironment.dist != Dist.DEDICATED_SERVER) {
            return;
        }
        CrackAuthBackend backend = new CrackAuthBackend(FMLPaths.CONFIGDIR.get(), (player, data) -> player.connection
                .send(new ClientboundCustomPayloadPacket(ForgePayload.create(CHANNEL, out -> out.writeBytes(data)))));

        // Optional, so connections from vanilla clients through the proxy accept it.
        ChannelBuilder.named(CHANNEL).optional().eventNetworkChannel()
                .addListener(event -> receive(backend, event));
        PlayerEvent.PlayerLoggedInEvent.BUS.addListener(event -> {
            if (event.getEntity() instanceof ServerPlayer player) {
                backend.joined(player);
            }
        });
        PlayerEvent.PlayerLoggedOutEvent.BUS.addListener(event -> {
            if (event.getEntity() instanceof ServerPlayer player) {
                backend.left(player);
            }
        });
        PlayerEvent.PlayerRespawnEvent.BUS.addListener(event -> {
            if (event.getEntity() instanceof ServerPlayer player) {
                backend.respawned(player);
            }
        });
        TickEvent.ServerTickEvent.Post.BUS.addListener(event -> backend.tick(event.server()));
        CrackAuthBackend.enabled("Forge");
    }

    /** Runs on the network thread; hands the frame to the server thread. */
    private static void receive(CrackAuthBackend backend, CustomPayloadEvent event) {
        CustomPayloadEvent.Context context = event.getSource();
        if (!context.isServerSide()) {
            return;
        }
        context.setPacketHandled(true);
        FriendlyByteBuf payload = event.getPayload();
        ServerPlayer player = context.getSender();
        if (payload == null || player == null || payload.readableBytes() > AuthFrame.FRAME_BYTES) {
            return;
        }
        byte[] data = new byte[payload.readableBytes()];
        payload.readBytes(data);
        context.enqueueWork(() -> backend.receive(player, data));
    }
}
