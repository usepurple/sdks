package dev.usepurple;

import java.math.BigInteger;
import java.security.MessageDigest;

public final class Ed25519 {
    private Ed25519() {}

    private static final BigInteger P = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19));
    private static final BigInteger L = BigInteger.ONE.shiftLeft(252).add(new BigInteger("27742317777372353535851937790883648493"));
    private static final BigInteger TWO = BigInteger.valueOf(2);
    private static final BigInteger D = mod(BigInteger.valueOf(-121665).multiply(inv(BigInteger.valueOf(121666))));
    private static final BigInteger I = TWO.modPow(P.subtract(BigInteger.ONE).shiftRight(2), P);
    private static final BigInteger[] B;

    static {
        BigInteger by = mod(BigInteger.valueOf(4).multiply(inv(BigInteger.valueOf(5))));
        BigInteger bx = recoverX(by, 0);
        B = new BigInteger[] {bx, by, BigInteger.ONE, mod(bx.multiply(by))};
    }

    private static BigInteger mod(BigInteger a) { return a.mod(P); }
    private static BigInteger inv(BigInteger a) { return mod(a).modPow(P.subtract(TWO), P); }

    private static BigInteger recoverX(BigInteger y, int sign) {
        if (y.compareTo(P) >= 0) return null;
        BigInteger y2 = y.multiply(y);
        BigInteger x2 = mod(y2.subtract(BigInteger.ONE).multiply(inv(D.multiply(y2).add(BigInteger.ONE))));
        if (x2.signum() == 0) return sign == 1 ? null : BigInteger.ZERO;
        BigInteger x = x2.modPow(P.add(BigInteger.valueOf(3)).shiftRight(3), P);
        if (mod(x.multiply(x).subtract(x2)).signum() != 0) x = mod(x.multiply(I));
        if (mod(x.multiply(x).subtract(x2)).signum() != 0) return null;
        if (x.testBit(0) != (sign == 1)) x = P.subtract(x);
        return x;
    }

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

    private static boolean equal(BigInteger[] p, BigInteger[] q) {
        return mod(p[0].multiply(q[2]).subtract(q[0].multiply(p[2]))).signum() == 0
            && mod(p[1].multiply(q[2]).subtract(q[1].multiply(p[2]))).signum() == 0;
    }

    private static BigInteger littleEndian(byte[] b, int offset, int count) {
        byte[] t = new byte[count + 1];
        for (int k = 0; k < count; k++) t[count - k] = b[offset + k];
        return new BigInteger(t);
    }

    private static BigInteger[] decompress(byte[] s, int offset) {
        BigInteger y = littleEndian(s, offset, 32);
        int sign = y.testBit(255) ? 1 : 0;
        y = y.clearBit(255);
        BigInteger x = recoverX(y, sign);
        if (x == null) return null;
        return new BigInteger[] {x, y, BigInteger.ONE, mod(x.multiply(y))};
    }

    public static boolean verify(byte[] publicKey, byte[] message, byte[] signature) {
        if (publicKey == null || publicKey.length != 32 || signature == null || signature.length != 64 || message == null) return false;
        BigInteger[] a = decompress(publicKey, 0);
        if (a == null) return false;
        BigInteger[] r = decompress(signature, 0);
        if (r == null) return false;
        BigInteger s = littleEndian(signature, 32, 32);
        if (s.compareTo(L) >= 0) return false;
        byte[] h;
        try {
            MessageDigest sha = MessageDigest.getInstance("SHA-512");
            sha.update(signature, 0, 32);
            sha.update(publicKey);
            sha.update(message);
            h = sha.digest();
        } catch (Exception e) {
            return false;
        }
        BigInteger k = littleEndian(h, 0, 64).mod(L);
        return equal(mul(s, B), add(r, mul(k, a)));
    }
}
