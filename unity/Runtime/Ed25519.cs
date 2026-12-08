// A copy of dotnet/src/Purple (the .NET SDK), so Unity gets the same code. Change it there, not here.
using System;
using System.Numerics;
using System.Security.Cryptography;

namespace UsePurple
{
    /// <summary>Ed25519 signature checking (RFC 8032), so the SDK needs no other packages. Verification only.</summary>
    public static class Ed25519
    {
        static readonly BigInteger P = BigInteger.Pow(2, 255) - 19;
        static readonly BigInteger L = BigInteger.Pow(2, 252) + BigInteger.Parse("27742317777372353535851937790883648493");
        static readonly BigInteger D = Mod(-121665 * Inv(121666));
        static readonly BigInteger I = BigInteger.ModPow(2, (P - 1) / 4, P);
        static readonly BigInteger[] B;

        static Ed25519()
        {
            var by = Mod(4 * Inv(5));
            var bx = RecoverX(by, 0) ?? throw new InvalidOperationException();
            B = new[] { bx, by, BigInteger.One, Mod(bx * by) };
        }

        static BigInteger Mod(BigInteger a) { var r = a % P; return r.Sign < 0 ? r + P : r; }
        static BigInteger Inv(BigInteger a) => BigInteger.ModPow(Mod(a), P - 2, P);

        static BigInteger? RecoverX(BigInteger y, int sign)
        {
            if (y >= P) return null;
            var x2 = Mod((y * y - 1) * Inv(D * y * y + 1));
            if (x2.IsZero) return sign == 1 ? (BigInteger?)null : BigInteger.Zero;
            var x = BigInteger.ModPow(x2, (P + 3) / 8, P);
            if (!Mod(x * x - x2).IsZero) x = Mod(x * I);
            if (!Mod(x * x - x2).IsZero) return null;
            if ((int)(x & 1) != sign) x = P - x;
            return x;
        }

        // Extended coordinates (X, Y, Z, T).
        static BigInteger[] Add(BigInteger[] p, BigInteger[] q)
        {
            var a = Mod((p[1] - p[0]) * (q[1] - q[0]));
            var b = Mod((p[1] + p[0]) * (q[1] + q[0]));
            var c = Mod(2 * p[3] * q[3] * D);
            var d = Mod(2 * p[2] * q[2]);
            var e = b - a; var f = d - c; var g = d + c; var h = b + a;
            return new[] { Mod(e * f), Mod(g * h), Mod(f * g), Mod(e * h) };
        }

        static BigInteger[] Mul(BigInteger s, BigInteger[] p)
        {
            var q = new[] { BigInteger.Zero, BigInteger.One, BigInteger.One, BigInteger.Zero };
            while (s > 0)
            {
                if (!(s & 1).IsZero) q = Add(q, p);
                p = Add(p, p);
                s >>= 1;
            }
            return q;
        }

        static bool Equal(BigInteger[] p, BigInteger[] q) =>
            Mod(p[0] * q[2] - q[0] * p[2]).IsZero && Mod(p[1] * q[2] - q[1] * p[2]).IsZero;

        static BigInteger LittleEndian(byte[] b, int offset, int count)
        {
            var t = new byte[count + 1];
            Array.Copy(b, offset, t, 0, count);
            return new BigInteger(t); // the extra zero byte keeps it positive
        }

        static BigInteger[]? Decompress(byte[] s, int offset)
        {
            var y = LittleEndian(s, offset, 32);
            var sign = (int)(y >> 255);
            y &= (BigInteger.One << 255) - 1;
            var x = RecoverX(y, sign);
            if (x == null) return null;
            return new[] { x.Value, y, BigInteger.One, Mod(x.Value * y) };
        }

        /// <summary>True if <paramref name="signature"/> (64 bytes) is valid for <paramref name="message"/> under <paramref name="publicKey"/> (32 bytes).</summary>
        public static bool Verify(byte[] publicKey, byte[] message, byte[] signature)
        {
            if (publicKey == null || publicKey.Length != 32 || signature == null || signature.Length != 64 || message == null) return false;
            var a = Decompress(publicKey, 0);
            if (a == null) return false;
            var r = Decompress(signature, 0);
            if (r == null) return false;
            var s = LittleEndian(signature, 32, 32);
            if (s >= L) return false;
            byte[] h;
            using (var sha = SHA512.Create())
            {
                var input = new byte[64 + message.Length];
                Array.Copy(signature, 0, input, 0, 32);
                Array.Copy(publicKey, 0, input, 32, 32);
                Array.Copy(message, 0, input, 64, message.Length);
                h = sha.ComputeHash(input);
            }
            var k = LittleEndian(h, 0, 64) % L;
            var sB = Mul(s, B);
            var kA = Mul(k, a);
            return Equal(sB, Add(r, kA));
        }
    }
}
