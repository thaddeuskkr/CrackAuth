package dev.tkkr.crackauth.minecraft;

import dev.tkkr.crackauth.common.AuthFrame;
import net.minecraft.network.RegistryFriendlyByteBuf;
import net.minecraft.network.codec.StreamCodec;
import net.minecraft.network.protocol.common.custom.CustomPacketPayload;
import net.minecraft.resources.Identifier;

/**
 * Raw bytes on {@link AuthFrame#CHANNEL}. Velocity sends authentication frames to the backend on it, and the backend
 * asks Velocity for a player's state with a one-byte message. Velocity never forwards it to or from a client. Fabric and
 * NeoForge send and receive it as this payload; Forge uses its own channel API.
 */
public record AuthPayload(byte[] data) implements CustomPacketPayload {
    public static final Type<AuthPayload> TYPE = new Type<>(Identifier.parse(AuthFrame.CHANNEL));
    public static final StreamCodec<RegistryFriendlyByteBuf, AuthPayload> CODEC = StreamCodec.of(
            (buffer, payload) -> buffer.writeBytes(payload.data()),
            buffer -> {
                int length = buffer.readableBytes();
                if (length > AuthFrame.FRAME_BYTES) {
                    buffer.skipBytes(length);
                    return new AuthPayload(new byte[0]);
                }
                byte[] data = new byte[length];
                buffer.readBytes(data);
                return new AuthPayload(data);
            });

    @Override
    public Type<AuthPayload> type() {
        return TYPE;
    }
}
