package dev.usepurple;

import java.math.BigInteger;
import java.security.MessageDigest;

final class ChaChaPoly {
    private ChaChaPoly() {}

    private static final BigInteger P1305 = BigInteger.ONE.shiftLeft(130).subtract(BigInteger.valueOf(5));
    private static final BigInteger CLAMP = new BigInteger("0ffffffc0ffffffc0ffffffc0fffffff", 16);
    private static final BigInteger MASK128 = BigInteger.ONE.shiftLeft(128).subtract(BigInteger.ONE);

    private static int le32(byte[] b, int o) {
        return (b[o] & 0xff) | (b[o + 1] & 0xff) << 8 | (b[o + 2] & 0xff) << 16 | (b[o + 3] & 0xff) << 24;
    }

    private static void qr(int[] x, int a, int b, int c, int d) {
        x[a] += x[b]; x[d] = Integer.rotateLeft(x[d] ^ x[a], 16);
        x[c] += x[d]; x[b] = Integer.rotateLeft(x[b] ^ x[c], 12);
        x[a] += x[b]; x[d] = Integer.rotateLeft(x[d] ^ x[a], 8);
        x[c] += x[d]; x[b] = Integer.rotateLeft(x[b] ^ x[c], 7);
    }

    private static void block(byte[] key, int counter, byte[] nonce, byte[] out) {
        int[] s = new int[16];
        s[0] = 0x61707865; s[1] = 0x3320646e; s[2] = 0x79622d32; s[3] = 0x6b206574;
        for (int i = 0; i < 8; i++) s[4 + i] = le32(key, i * 4);
        s[12] = counter; s[13] = le32(nonce, 0); s[14] = le32(nonce, 4); s[15] = le32(nonce, 8);
        int[] x = s.clone();
        for (int r = 0; r < 10; r++) {
            qr(x, 0, 4, 8, 12); qr(x, 1, 5, 9, 13); qr(x, 2, 6, 10, 14); qr(x, 3, 7, 11, 15);
            qr(x, 0, 5, 10, 15); qr(x, 1, 6, 11, 12); qr(x, 2, 7, 8, 13); qr(x, 3, 4, 9, 14);
        }
        for (int i = 0; i < 16; i++) {
            int v = x[i] + s[i];
            out[i * 4] = (byte) v; out[i * 4 + 1] = (byte) (v >>> 8); out[i * 4 + 2] = (byte) (v >>> 16); out[i * 4 + 3] = (byte) (v >>> 24);
        }
    }

    private static BigInteger le(byte[] b, int off, int len) {
        byte[] t = new byte[len + 1];
        for (int k = 0; k < len; k++) t[len - k] = b[off + k];
        return new BigInteger(t);
    }

    private static byte[] poly1305(byte[] key, byte[] m) {
        BigInteger r = le(key, 0, 16).and(CLAMP);
        BigInteger s = le(key, 16, 16);
        BigInteger acc = BigInteger.ZERO;
        for (int off = 0; off < m.length; off += 16) {
            int n = Math.min(16, m.length - off);
            BigInteger blk = le(m, off, n).setBit(8 * n);
            acc = acc.add(blk).multiply(r).mod(P1305);
        }
        BigInteger t = acc.add(s).and(MASK128);
        byte[] tag = new byte[16];
        for (int k = 0; k < 16; k++) tag[k] = t.shiftRight(8 * k).byteValue();
        return tag;
    }

    static byte[] open(byte[] key, byte[] nonce, byte[] data, byte[] aad) {
        if (key.length != 32 || nonce.length != 12 || data.length < 16) return null;
        int n = data.length - 16;
        byte[] ks = new byte[64];
        block(key, 0, nonce, ks);
        byte[] otk = new byte[32];
        System.arraycopy(ks, 0, otk, 0, 32);
        int pa = (16 - aad.length % 16) % 16, pc = (16 - n % 16) % 16;
        byte[] mac = new byte[aad.length + pa + n + pc + 16];
        System.arraycopy(aad, 0, mac, 0, aad.length);
        System.arraycopy(data, 0, mac, aad.length + pa, n);
        int lo = aad.length + pa + n + pc;
        for (int i = 0; i < 8; i++) {
            mac[lo + i] = (byte) ((long) aad.length >>> (8 * i));
            mac[lo + 8 + i] = (byte) ((long) n >>> (8 * i));
        }
        byte[] tag = poly1305(otk, mac);
        byte[] given = new byte[16];
        System.arraycopy(data, n, given, 0, 16);
        if (!MessageDigest.isEqual(tag, given)) return null;
        byte[] plain = new byte[n];
        for (int off = 0, ctr = 1; off < n; off += 64, ctr++) {
            block(key, ctr, nonce, ks);
            for (int i = 0; i < 64 && off + i < n; i++) plain[off + i] = (byte) (data[off + i] ^ ks[i]);
        }
        return plain;
    }
}
