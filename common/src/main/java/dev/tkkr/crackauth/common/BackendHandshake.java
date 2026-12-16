package dev.tkkr.crackauth.common;

import java.util.Arrays;
import java.util.UUID;

/** Server-thread state for one connection. A retry may repeat an ACK but never the unlock. */
public final class BackendHandshake {
    private byte[] accepted;
    private long acceptedAt;

    public byte[] retry(byte[] frame, long now) {
        return accepted != null && now - acceptedAt <= AuthFrame.MAX_AGE.toMillis() && Arrays.equals(accepted, frame)
                ? BackendProtocol.acknowledgement(accepted) : null;
    }

    /** Returns null exactly once for a verified frame, or a refusal reason. */
    public String verify(UUID player, byte[] data, long now, AuthFrame primary, AuthFrame rotation, NonceCache nonces) {
        AuthFrame.Result result = primary.verify(data, player, now);
        if (result.refusal() == AuthFrame.Refusal.BAD_MAC && rotation != null) {
            result = rotation.verify(data, player, now);
        }
        if (result.frame() == null) {
            return result.refusal().name();
        }
        if (accepted != null || !nonces.accept(result.frame().nonce(), now)) {
            return "REPLAY";
        }
        accepted = data.clone();
        acceptedAt = now;
        return null;
    }
}
