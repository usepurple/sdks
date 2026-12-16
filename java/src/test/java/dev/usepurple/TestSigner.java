package dev.usepurple;

import java.math.BigInteger;
import java.security.MessageDigest;
import java.util.Arrays;

final class TestSigner {
    private static final BigInteger P = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19));
    private static final BigInteger L = BigInteger.ONE.shiftLeft(252).add(new BigInteger("27742317777372353535851937790883648493"));
    private static final BigInteger TWO = BigInteger.valueOf(2);
    private static final BigInteger D = mod(BigInteger.valueOf(-121665).multiply(inv(BigInteger.valueOf(121666))));
    private static final BigInteger I = TWO.modPow(P.subtract(BigInteger.ONE).shiftRight(2), P);
    private static final BigInteger[] B;

    static {
        BigInteger by = mod(BigInteger.valueOf(4).multiply(inv(BigInteger.valueOf(5))));
        BigInteger x2 = mod(by.multiply(by).subtract(BigInteger.ONE).multiply(inv(D.multiply(by).multiply(by).add(BigInteger.ONE))));
        BigInteger bx = x2.modPow(P.add(BigInteger.valueOf(3)).shiftRight(3), P);
        if (mod(bx.multiply(bx).subtract(x2)).signum() != 0) bx = mod(bx.multiply(I));
        if (bx.testBit(0)) bx = P.subtract(bx);
        B = new BigInteger[] {bx, by, BigInteger.ONE, mod(bx.multiply(by))};
    }

    private final byte[] prefix;
    private final BigInteger scalar;
    final byte[] publicKey;

    TestSigner(byte[] seed) {
        byte[] h = sha512(seed);
        byte[] a = Arrays.copyOfRange(h, 0, 32);
        a[0] &= (byte) 248;
        a[31] &= (byte) 127;
        a[31] |= (byte) 64;
        scalar = littleEndian(a);
        prefix = Arrays.copyOfRange(h, 32, 64);
        publicKey = encode(mul(scalar, B));
    }

    byte[] sign(byte[] message) {
        BigInteger r = littleEndian(sha512(prefix, message)).mod(L);
        byte[] rs = encode(mul(r, B));
        BigInteger k = littleEndian(sha512(rs, publicKey, message)).mod(L);
        BigInteger s = r.add(k.multiply(scalar)).mod(L);
        byte[] out = new byte[64];
        System.arraycopy(rs, 0, out, 0, 32);
        System.arraycopy(toLittleEndian(s), 0, out, 32, 32);
        return out;
    }

    private static BigInteger mod(BigInteger a) { return a.mod(P); }
    private static BigInteger inv(BigInteger a) { return mod(a).modPow(P.subtract(TWO), P); }

    private static BigInteger[] add(BigInteger[] p, BigInteger[] q) {
        BigInteger a = mod(p[1].subtract(p[0]).multiply(q[1].subtract(q[0])));
        BigInteger b = mod(p[1].add(p[0]).multiply(q[1].add(q[0])));
        BigInteger c = mod(TWO.multiply(p[3]).multiply(q[3]).multiply(D));
        BigInteger d = mod(TWO.multiply(p[2]).multiply(q[2]));
        BigInteger e = b.subtract(a), f = d.subtract(c), g = d.add(c), h = b.add(a);
        return new BigInteger[] {mod(e.multiply(f)), mod(g.multiply(h)), mod(f.multiply(g)), mod(e.multiply(h))};
    }

    private static BigInteger[] mul(BigInteger s, BigInteger[] p) {
        BigInteger[] q = {BigInteger.ZERO, BigInteger.ONE, BigInteger.ONE, BigInteger.ZERO};
        while (s.signum() > 0) {
            if (s.testBit(0)) q = add(q, p);
            p = add(p, p);
            s = s.shiftRight(1);
        }
        return q;
    }

    private static byte[] encode(BigInteger[] p) {
        BigInteger zi = inv(p[2]);
        BigInteger x = mod(p[0].multiply(zi)), y = mod(p[1].multiply(zi));
        byte[] out = toLittleEndian(y);
        if (x.testBit(0)) out[31] |= (byte) 0x80;
        return out;
    }

    private static BigInteger littleEndian(byte[] b) {
        byte[] t = new byte[b.length + 1];
        for (int k = 0; k < b.length; k++) t[b.length - k] = b[k];
        return new BigInteger(t);
    }

    private static byte[] toLittleEndian(BigInteger v) {
        byte[] big = v.toByteArray();
        byte[] out = new byte[32];
        for (int k = 0; k < 32 && k < big.length; k++) out[k] = big[big.length - 1 - k];
        return out;
    }

    private static byte[] sha512(byte[]... parts) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-512");
            for (byte[] part : parts) md.update(part);
            return md.digest();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
