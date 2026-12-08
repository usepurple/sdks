// A copy of dotnet/src/Purple (the .NET SDK), so Unity gets the same code. Change it there, not here.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace UsePurple
{
    /// <summary>A small JSON reader and writer, so the SDK needs no packages on .NET Framework.
    /// Objects are Dictionary&lt;string, object?&gt;, arrays List&lt;object?&gt;, numbers double.</summary>
    internal static class Json
    {
        public static object? Parse(string text)
        {
            int i = 0;
            var v = Value(text, ref i, 0);
            Ws(text, ref i);
            if (i != text.Length) throw new FormatException("Extra text after JSON.");
            return v;
        }

        static void Ws(string s, ref int i) { while (i < s.Length && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r')) i++; }

        static object? Value(string s, ref int i, int depth)
        {
            if (depth > 64) throw new FormatException("Too deep.");
            Ws(s, ref i);
            if (i >= s.Length) throw new FormatException("Unexpected end.");
            char c = s[i];
            if (c == '{')
            {
                var o = new Dictionary<string, object?>();
                i++; Ws(s, ref i);
                if (i < s.Length && s[i] == '}') { i++; return o; }
                while (true)
                {
                    Ws(s, ref i);
                    var k = Str(s, ref i);
                    Ws(s, ref i);
                    if (i >= s.Length || s[i] != ':') throw new FormatException("Expected ':'.");
                    i++;
                    o[k] = Value(s, ref i, depth + 1);
                    Ws(s, ref i);
                    if (i < s.Length && s[i] == ',') { i++; continue; }
                    if (i < s.Length && s[i] == '}') { i++; return o; }
                    throw new FormatException("Expected ',' or '}'.");
                }
            }
            if (c == '[')
            {
                var a = new List<object?>();
                i++; Ws(s, ref i);
                if (i < s.Length && s[i] == ']') { i++; return a; }
                while (true)
                {
                    a.Add(Value(s, ref i, depth + 1));
                    Ws(s, ref i);
                    if (i < s.Length && s[i] == ',') { i++; continue; }
                    if (i < s.Length && s[i] == ']') { i++; return a; }
                    throw new FormatException("Expected ',' or ']'.");
                }
            }
            if (c == '"') return Str(s, ref i);
            if (string.CompareOrdinal(s, i, "true", 0, 4) == 0) { i += 4; return true; }
            if (string.CompareOrdinal(s, i, "false", 0, 5) == 0) { i += 5; return false; }
            if (string.CompareOrdinal(s, i, "null", 0, 4) == 0) { i += 4; return null; }
            int start = i;
            while (i < s.Length && "+-0123456789.eE".IndexOf(s[i]) >= 0) i++;
            if (start == i) throw new FormatException("Unexpected character.");
            return double.Parse(s.Substring(start, i - start), NumberStyles.Float, CultureInfo.InvariantCulture);
        }

        static string Str(string s, ref int i)
        {
            if (i >= s.Length || s[i] != '"') throw new FormatException("Expected a string.");
            i++;
            var sb = new StringBuilder();
            while (i < s.Length && s[i] != '"')
            {
                char c = s[i++];
                if (c != '\\') { sb.Append(c); continue; }
                if (i >= s.Length) break;
                char e = s[i++];
                switch (e)
                {
                    case '"': sb.Append('"'); break;
                    case '\\': sb.Append('\\'); break;
                    case '/': sb.Append('/'); break;
                    case 'b': sb.Append('\b'); break;
                    case 'f': sb.Append('\f'); break;
                    case 'n': sb.Append('\n'); break;
                    case 'r': sb.Append('\r'); break;
                    case 't': sb.Append('\t'); break;
                    case 'u':
                        sb.Append((char)int.Parse(s.Substring(i, 4), NumberStyles.HexNumber, CultureInfo.InvariantCulture));
                        i += 4; break;
                    default: throw new FormatException("Bad escape.");
                }
            }
            if (i >= s.Length) throw new FormatException("Unterminated string.");
            i++;
            return sb.ToString();
        }

        public static string Quote(string? s)
        {
            if (s == null) return "null";
            var sb = new StringBuilder("\"");
            foreach (var c in s)
            {
                if (c == '"') sb.Append("\\\"");
                else if (c == '\\') sb.Append("\\\\");
                else if (c < 0x20) sb.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                else sb.Append(c);
            }
            return sb.Append('"').ToString();
        }

        public static Dictionary<string, object?>? Obj(object? o, string key) => o is Dictionary<string, object?> d && d.TryGetValue(key, out var v) ? v as Dictionary<string, object?> : null;
        public static string? Str(object? o, string key) => o is Dictionary<string, object?> d && d.TryGetValue(key, out var v) ? v as string : null;
        public static double? Num(object? o, string key) => o is Dictionary<string, object?> d && d.TryGetValue(key, out var v) && v is double n ? n : (double?)null;
        public static bool True(object? o, string key) => o is Dictionary<string, object?> d && d.TryGetValue(key, out var v) && v is bool b && b;
        public static bool? Bool(object? o, string key) => o is Dictionary<string, object?> d && d.TryGetValue(key, out var v) && v is bool b ? b : (bool?)null;
    }
}
