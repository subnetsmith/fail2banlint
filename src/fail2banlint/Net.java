package fail2banlint;

import java.math.BigInteger;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Locale;

/** An IPv4 or IPv6 address or CIDR range from an ignoreip line. */
final class Net {

    final BigInteger addr;
    final int prefix;
    final boolean v6;

    private Net(BigInteger addr, int prefix, boolean v6) {
        this.addr = addr;
        this.prefix = prefix;
        this.v6 = v6;
    }

    // Ranges that are only reachable from inside your own network. A wide range
    // inside one of these is normal ("10.0.0.0/8"); a wide public one is not.
    private static final String[] PRIVATE = {
            "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
            "100.64.0.0/10", "fc00::/7", "fe80::/10", "::1/128"};

    /**
     * Parses "a.b.c.d", "a.b.c.d/24", "a.b.c.d/255.255.255.0", IPv6 with or without
     * "/len" and "[...]". Returns null for anything else, like fail2ban's IPAddr,
     * which then treats the text as a host name.
     */
    static Net parse(String text) {
        String s = text;
        if (s.length() > 2 && s.startsWith("[") && s.endsWith("]")) s = s.substring(1, s.length() - 1);
        String mask = null;
        int slash = s.indexOf('/');
        if (slash >= 0) {
            mask = s.substring(slash + 1);
            s = s.substring(0, slash);
        }
        boolean v6 = s.contains(":");
        BigInteger a = v6 ? parseV6(s) : parseV4(s);
        if (a == null) return null;
        int bits = v6 ? 128 : 32;
        int prefix = bits;
        if (mask != null) {
            if (mask.matches("\\d{1,3}")) {
                prefix = Integer.parseInt(mask);
            } else {
                BigInteger m = v6 ? parseV6(mask) : parseV4(mask);
                if (m == null) return null;
                prefix = m.bitCount();
                // A mask must be ones then zeros, e.g. 255.255.0.0, never 255.0.255.0.
                if (!m.equals(onesPrefix(prefix, bits))) return null;
            }
            if (prefix > bits) return null;
        }
        return new Net(a.and(onesPrefix(prefix, bits)), prefix, v6);
    }

    private static BigInteger onesPrefix(int prefix, int bits) {
        return BigInteger.ONE.shiftLeft(bits).subtract(BigInteger.ONE)
                .xor(BigInteger.ONE.shiftLeft(bits - prefix).subtract(BigInteger.ONE));
    }

    /** Strict dotted quad, like inet_pton: four parts, 0-255, no leading '+' or zeros, no short forms. */
    private static BigInteger parseV4(String s) {
        String[] p = s.split("\\.", -1);
        if (p.length != 4) return null;
        long v = 0;
        for (String part : p) {
            if (!part.matches("0|[1-9]\\d{0,2}")) return null;
            int n = Integer.parseInt(part);
            if (n > 255) return null;
            v = v * 256 + n;
        }
        return BigInteger.valueOf(v);
    }

    private static BigInteger parseV6(String s) {
        // Only hex digits, ':' and '.' get here, and the text contains ':', so
        // InetAddress parses it as a literal and never makes a DNS lookup.
        if (!s.matches("[0-9a-fA-F:.]+") || !s.contains(":")) return null;
        try {
            byte[] b = InetAddress.getByName(s).getAddress();
            if (b.length == 4) { // "::ffff:1.2.3.4" comes back as IPv4; keep it in the IPv6 space
                byte[] full = new byte[16];
                full[10] = (byte) 0xff;
                full[11] = (byte) 0xff;
                System.arraycopy(b, 0, full, 12, 4);
                b = full;
            }
            return new BigInteger(1, b);
        } catch (UnknownHostException e) {
            return null;
        }
    }

    boolean contains(Net other) {
        return v6 == other.v6 && other.prefix >= prefix
                && other.addr.and(onesPrefix(prefix, v6 ? 128 : 32)).equals(addr);
    }

    /** Wide enough that whitelisting it means trusting strangers. */
    boolean isWide() {
        for (String p : PRIVATE) {
            if (parse(p).contains(this)) return false;
        }
        return v6 ? prefix < 32 : prefix < 16;
    }

    String describeSize() {
        if (v6) return "a /" + prefix + " IPv6 range";
        return String.format(Locale.ROOT, "%,d addresses", 1L << (32 - prefix));
    }
}
