package dev.tkkr.crackauth.common;

import java.nio.ByteBuffer;
import java.util.Arrays;

/** Backend-to-proxy messages. Neither message authorizes a player. */
public final class BackendProtocol {
    private BackendProtocol() {
    }

    /** Version zero denotes the original one-byte HELLO, which uses v1 authentication frames. */
    public record Hello(int version, int timeoutSeconds, boolean configured) {
        public boolean compatible() {
            return version == AuthFrame.VERSION || (version == 0 && AuthFrame.VERSION == 1);
        }

        public boolean accepts(byte[] data, byte[] frame) {
            return Arrays.equals(data, version == 0 ? new byte[]{AuthFrame.ACK} : acknowledgement(frame));
        }
    }

    public static byte[] hello(int seconds, boolean configured) {
        return ByteBuffer.allocate(5).put(AuthFrame.HELLO).put((byte) AuthFrame.VERSION)
                .putShort((short) seconds).put((byte) (configured ? 1 : 0)).array();
    }

    public static Hello parse(byte[] data) {
        if (data.length == 0 || data[0] != AuthFrame.HELLO) {
            return null;
        }
        if (data.length == 1) {
            return new Hello(0, 0, true);
        }
        if (data.length != 5 || data[1] == 0 || (data[4] != 0 && data[4] != 1)) {
            return null;
        }
        int seconds = Short.toUnsignedInt(ByteBuffer.wrap(data).getShort(2));
        return seconds == 0 ? null : new Hello(Byte.toUnsignedInt(data[1]), seconds, data[4] == 1);
    }

    /** Echo the frame nonce so a delayed ACK cannot complete a different delivery. */
    public static byte[] acknowledgement(byte[] frame) {
        if (frame.length != AuthFrame.FRAME_BYTES) {
            throw new IllegalArgumentException("Invalid authentication frame size");
        }
        return ByteBuffer.allocate(2 + AuthFrame.NONCE_BYTES).put(AuthFrame.ACK).put((byte) AuthFrame.VERSION)
                .put(frame, AuthFrame.BODY_BYTES - AuthFrame.NONCE_BYTES, AuthFrame.NONCE_BYTES).array();
    }
}
