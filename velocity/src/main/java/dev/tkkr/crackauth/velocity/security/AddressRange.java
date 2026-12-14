package dev.tkkr.crackauth.velocity.security;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Arrays;

/**
 * One address or a CIDR range of them, such as {@code 127.0.0.1} or {@code 173.245.48.0/20}. IPv4-mapped IPv6
 * addresses count as the IPv4 address they carry, on both sides.
 */
public final class AddressRange {
    /** Ranges wider than these would trust a large part of the internet, which is never what's meant. */
    private static final int MIN_IPV4_BITS = 8;
    private static final int MIN_IPV6_BITS = 16;

    private final byte[] network;
    private final int bits;
    private final AddressPrefix prefix;

    private AddressRange(byte[] network, int bits) {
        this.network = network;
        this.bits = bits;
        this.prefix = new AddressPrefix(bits, bits);
    }

    /**
     * Parses {@code address} or {@code address/bits}. Only IP literals are accepted, so nothing is ever looked up in
     * DNS, and the address must be the start of its range ({@code 10.0.0.0/8}, not {@code 10.1.2.3/8}).
     */
    public static AddressRange parse(String value) {
        String text = value.strip();
        int slash = text.indexOf('/');
        String host = slash < 0 ? text : text.substring(0, slash);
        if (!host.matches("[0-9.]+|[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*") || host.length() > 45) {
            throw new IllegalArgumentException("not an IP address or range: " + value);
        }
        byte[] raw;
        try {
            raw = InetAddress.getByName(host).getAddress();
        } catch (UnknownHostException e) {
            throw new IllegalArgumentException("not an IP address or range: " + value);
        }
        byte[] address = AddressPrefix.canonical(AddressPrefix.fromBytes(raw));
        // Java turns ::ffff:a.b.c.d into an IPv4 address by itself, so the text says whether it was written mapped.
        boolean mapped = host.contains(":") && address.length == 4;
        int max = address.length * 8;
        int bits = max;
        if (slash >= 0) {
            String suffix = text.substring(slash + 1);
            if (!suffix.matches("[0-9]{1,3}")) {
                throw new IllegalArgumentException("not an IP address or range: " + value);
            }
            bits = Integer.parseInt(suffix);
            if (mapped) {
                // An IPv4-mapped IPv6 range such as ::ffff:10.0.0.0/104 covers IPv4 addresses.
                bits -= 96;
            }
            if (bits < 0 || bits > max) {
                throw new IllegalArgumentException("the range is out of bounds: " + value);
            }
        }
        if (bits < (address.length == 4 ? MIN_IPV4_BITS : MIN_IPV6_BITS)) {
            throw new IllegalArgumentException("the range is too wide to trust: " + value);
        }
        byte[] start = masked(address, bits);
        if (!Arrays.equals(start, address)) {
            throw new IllegalArgumentException(value + " isn't the start of its range; did you mean "
                    + AddressPrefix.fromBytes(start).getHostAddress() + "/" + bits + "?");
        }
        return new AddressRange(start, bits);
    }

    private static byte[] masked(byte[] address, int bits) {
        byte[] result = address.clone();
        for (int i = 0; i < result.length; i++) {
            int keep = Math.max(0, Math.min(8, bits - i * 8));
            result[i] &= (byte) (0xFF << (8 - keep));
        }
        return result;
    }

    /** Whether the address falls in this range. Addresses of the other family never do. */
    public boolean contains(InetAddress address) {
        return prefix.matches(network, AddressPrefix.canonical(address));
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof AddressRange range && bits == range.bits && Arrays.equals(network, range.network);
    }

    @Override
    public int hashCode() {
        return 31 * Arrays.hashCode(network) + bits;
    }

    @Override
    public String toString() {
        return AddressPrefix.fromBytes(network).getHostAddress() + "/" + bits;
    }
}
