// A copy of dotnet/src/Purple (the .NET SDK), so Unity gets the same code. Change it there, not here.
using System;

namespace UsePurple
{
    /// <summary>
    /// ChaCha20-Poly1305 (RFC 8439), decrypt only, for opening protected content. Written out here so it works the same on
    /// every .NET (and Unity) without relying on the operating system's crypto.
    /// </summary>
    internal static class ChaChaPoly
    {
        static uint Rotl(uint v, int c) => (v << c) | (v >> (32 - c));
        static uint Le32(byte[] b, int o) => (uint)(b[o] | b[o + 1] << 8 | b[o + 2] << 16 | b[o + 3] << 24);

        static void Block(byte[] key, uint counter, byte[] nonce, byte[] out64)
        {
            var s = new uint[16];
            s[0] = 0x61707865; s[1] = 0x3320646e; s[2] = 0x79622d32; s[3] = 0x6b206574;
            for (int i = 0; i < 8; i++) s[4 + i] = Le32(key, i * 4);
            s[12] = counter; s[13] = Le32(nonce, 0); s[14] = Le32(nonce, 4); s[15] = Le32(nonce, 8);
            var x = (uint[])s.Clone();
            for (int r = 0; r < 10; r++)
            {
                Qr(x, 0, 4, 8, 12); Qr(x, 1, 5, 9, 13); Qr(x, 2, 6, 10, 14); Qr(x, 3, 7, 11, 15);
                Qr(x, 0, 5, 10, 15); Qr(x, 1, 6, 11, 12); Qr(x, 2, 7, 8, 13); Qr(x, 3, 4, 9, 14);
            }
            for (int i = 0; i < 16; i++) { uint v = x[i] + s[i]; out64[i * 4] = (byte)v; out64[i * 4 + 1] = (byte)(v >> 8); out64[i * 4 + 2] = (byte)(v >> 16); out64[i * 4 + 3] = (byte)(v >> 24); }
        }

        static void Qr(uint[] x, int a, int b, int c, int d)
        {
            x[a] += x[b]; x[d] = Rotl(x[d] ^ x[a], 16);
            x[c] += x[d]; x[b] = Rotl(x[b] ^ x[c], 12);
            x[a] += x[b]; x[d] = Rotl(x[d] ^ x[a], 8);
            x[c] += x[d]; x[b] = Rotl(x[b] ^ x[c], 7);
        }

        /// <summary>Poly1305 with 26-bit limbs (the poly1305-donna layout).</summary>
        static byte[] Poly1305(byte[] key, byte[] m)
        {
            uint r0 = Le32(key, 0) & 0x3ffffff, r1 = (Le32(key, 3) >> 2) & 0x3ffff03, r2 = (Le32(key, 6) >> 4) & 0x3ffc0ff, r3 = (Le32(key, 9) >> 6) & 0x3f03fff, r4 = (Le32(key, 12) >> 8) & 0x00fffff;
            uint s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
            uint h0 = 0, h1 = 0, h2 = 0, h3 = 0, h4 = 0;
            var blk = new byte[17];
            for (int off = 0; off < m.Length; off += 16)
            {
                int n = Math.Min(16, m.Length - off);
                Array.Clear(blk, 0, 17); Array.Copy(m, off, blk, 0, n); blk[n] = 1;
                h0 += Le32(blk, 0) & 0x3ffffff; h1 += (Le32(blk, 3) >> 2) & 0x3ffffff; h2 += (Le32(blk, 6) >> 4) & 0x3ffffff; h3 += (Le32(blk, 9) >> 6) & 0x3ffffff;
                h4 += (Le32(blk, 12) >> 8) | ((uint)blk[16] << 24);
                ulong d0 = (ulong)h0 * r0 + (ulong)h1 * s4 + (ulong)h2 * s3 + (ulong)h3 * s2 + (ulong)h4 * s1;
                ulong d1 = (ulong)h0 * r1 + (ulong)h1 * r0 + (ulong)h2 * s4 + (ulong)h3 * s3 + (ulong)h4 * s2;
                ulong d2 = (ulong)h0 * r2 + (ulong)h1 * r1 + (ulong)h2 * r0 + (ulong)h3 * s4 + (ulong)h4 * s3;
                ulong d3 = (ulong)h0 * r3 + (ulong)h1 * r2 + (ulong)h2 * r1 + (ulong)h3 * r0 + (ulong)h4 * s4;
                ulong d4 = (ulong)h0 * r4 + (ulong)h1 * r3 + (ulong)h2 * r2 + (ulong)h3 * r1 + (ulong)h4 * r0;
                ulong c = d0 >> 26; h0 = (uint)d0 & 0x3ffffff;
                d1 += c; c = d1 >> 26; h1 = (uint)d1 & 0x3ffffff;
                d2 += c; c = d2 >> 26; h2 = (uint)d2 & 0x3ffffff;
                d3 += c; c = d3 >> 26; h3 = (uint)d3 & 0x3ffffff;
                d4 += c; c = d4 >> 26; h4 = (uint)d4 & 0x3ffffff;
                h0 += (uint)c * 5; c = h0 >> 26; h0 &= 0x3ffffff; h1 += (uint)c;
            }
            uint cc = h1 >> 26; h1 &= 0x3ffffff; h2 += cc; cc = h2 >> 26; h2 &= 0x3ffffff; h3 += cc; cc = h3 >> 26; h3 &= 0x3ffffff; h4 += cc; cc = h4 >> 26; h4 &= 0x3ffffff; h0 += cc * 5; cc = h0 >> 26; h0 &= 0x3ffffff; h1 += cc;
            uint g0 = h0 + 5; cc = g0 >> 26; g0 &= 0x3ffffff; uint g1 = h1 + cc; cc = g1 >> 26; g1 &= 0x3ffffff; uint g2 = h2 + cc; cc = g2 >> 26; g2 &= 0x3ffffff; uint g3 = h3 + cc; cc = g3 >> 26; g3 &= 0x3ffffff; uint g4 = h4 + cc - (1u << 26);
            uint mask = (g4 >> 31) - 1; // all ones when h >= p
            h0 = (h0 & ~mask) | (g0 & mask); h1 = (h1 & ~mask) | (g1 & mask); h2 = (h2 & ~mask) | (g2 & mask); h3 = (h3 & ~mask) | (g3 & mask); h4 = (h4 & ~mask) | (g4 & mask);
            ulong f0 = (h0 | h1 << 26) & 0xffffffff, f1 = (h1 >> 6 | h2 << 20) & 0xffffffff, f2 = (h2 >> 12 | h3 << 14) & 0xffffffff, f3 = (h3 >> 18 | h4 << 8) & 0xffffffff;
            f0 += Le32(key, 16); f1 += Le32(key, 20) + (f0 >> 32); f2 += Le32(key, 24) + (f1 >> 32); f3 += Le32(key, 28) + (f2 >> 32);
            var tag = new byte[16];
            ulong[] fs = { f0, f1, f2, f3 };
            for (int i = 0; i < 4; i++) { uint v = (uint)fs[i]; tag[i * 4] = (byte)v; tag[i * 4 + 1] = (byte)(v >> 8); tag[i * 4 + 2] = (byte)(v >> 16); tag[i * 4 + 3] = (byte)(v >> 24); }
            return tag;
        }

        /// <summary>Decrypts and checks <paramref name="data"/> (ciphertext, then the 16-byte tag). Null if it was changed.</summary>
        public static byte[]? Open(byte[] key, byte[] nonce, byte[] data, byte[] aad)
        {
            if (key.Length != 32 || nonce.Length != 12 || data.Length < 16) return null;
            int n = data.Length - 16;
            var ks = new byte[64];
            Block(key, 0, nonce, ks);
            var otk = new byte[32]; Array.Copy(ks, otk, 32);
            int pa = (16 - aad.Length % 16) % 16, pc = (16 - n % 16) % 16;
            var mac = new byte[aad.Length + pa + n + pc + 16];
            Array.Copy(aad, 0, mac, 0, aad.Length);
            Array.Copy(data, 0, mac, aad.Length + pa, n);
            int lo = aad.Length + pa + n + pc;
            for (int i = 0; i < 8; i++) { mac[lo + i] = (byte)((ulong)aad.Length >> (8 * i)); mac[lo + 8 + i] = (byte)((ulong)n >> (8 * i)); }
            var tag = Poly1305(otk, mac);
            int diff = 0;
            for (int i = 0; i < 16; i++) diff |= tag[i] ^ data[n + i];
            if (diff != 0) return null;
            var plain = new byte[n];
            for (int off = 0, ctr = 1; off < n; off += 64, ctr++)
            {
                Block(key, (uint)ctr, nonce, ks);
                for (int i = 0; i < 64 && off + i < n; i++) plain[off + i] = (byte)(data[off + i] ^ ks[i]);
            }
            return plain;
        }
    }
}
