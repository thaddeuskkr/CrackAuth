package dev.tkkr.crackauth.velocity.security;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Arrays;

/** Compares addresses by a network prefix, treating IPv4-mapped IPv6 addresses as the IPv4 address they carry. */
public final class AddressPrefix {
    private final int ipv4Bits;
    private final int ipv6Bits;

    public AddressPrefix(int ipv4Bits, int ipv6Bits) {
        this.ipv4Bits = ipv4Bits;
        this.ipv6Bits = ipv6Bits;
    }

    /** The address as 4 or 16 bytes, unwrapping an IPv4-mapped IPv6 address to its 4 bytes. */
    public static byte[] canonical(InetAddress address) {
        byte[] bytes = address.getAddress();
        if (bytes.length == 16 && isMapped(bytes)) {
            return Arrays.copyOfRange(bytes, 12, 16);
        }
        return bytes;
    }

    public static InetAddress fromBytes(byte[] bytes) {
        try {
            return InetAddress.getByAddress(bytes);
        } catch (UnknownHostException e) {
            throw new IllegalArgumentException("Not an IP address: " + bytes.length + " bytes", e);
        }
    }

    /** Whether both addresses share the configured prefix of their family. Addresses of different families never do. */
    public boolean matches(byte[] left, byte[] right) {
        if (left.length != right.length) {
            return false;
        }
        int bits = left.length == 4 ? ipv4Bits : ipv6Bits;
        int full = bits / 8;
        for (int i = 0; i < full; i++) {
            if (left[i] != right[i]) {
                return false;
            }
        }
        int rest = bits % 8;
        if (rest == 0) {
            return true;
        }
        int mask = 0xFF << (8 - rest) & 0xFF;
        return (left[full] & mask) == (right[full] & mask);
    }

    /** The prefix an address falls in, as text, for keying lockouts and rate limits by network rather than address. */
    public String key(byte[] address) {
        int bits = address.length == 4 ? ipv4Bits : ipv6Bits;
        byte[] masked = address.clone();
        for (int i = 0; i < masked.length; i++) {
            int keep = Math.max(0, Math.min(8, bits - i * 8));
            masked[i] &= (byte) (0xFF << (8 - keep));
        }
        InetAddress network = fromBytes(masked);
        return (network instanceof Inet4Address ? network.getHostAddress()
                : ((Inet6Address) network).getHostAddress()) + "/" + bits;
    }

    private static boolean isMapped(byte[] bytes) {
        for (int i = 0; i < 10; i++) {
            if (bytes[i] != 0) {
                return false;
            }
        }
        return bytes[10] == (byte) 0xFF && bytes[11] == (byte) 0xFF;
    }
}
