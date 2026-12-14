package dev.usepurple;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

final class Json {
    private Json() {}

    static Object parse(String text) {
        int[] i = {0};
        Object v = value(text, i, 0);
        ws(text, i);
        if (i[0] != text.length()) throw new IllegalArgumentException("Extra text after JSON.");
        return v;
    }

    private static void ws(String s, int[] i) {
        while (i[0] < s.length()) {
            char c = s.charAt(i[0]);
            if (c != ' ' && c != '\t' && c != '\n' && c != '\r') break;
            i[0]++;
        }
    }

    private static Object value(String s, int[] i, int depth) {
        if (depth > 64) throw new IllegalArgumentException("Too deep.");
        ws(s, i);
        if (i[0] >= s.length()) throw new IllegalArgumentException("Unexpected end.");
        char c = s.charAt(i[0]);
        if (c == '{') {
            Map<String, Object> o = new LinkedHashMap<>();
            i[0]++;
            ws(s, i);
            if (i[0] < s.length() && s.charAt(i[0]) == '}') { i[0]++; return o; }
            while (true) {
                ws(s, i);
                String k = str(s, i);
                ws(s, i);
                if (i[0] >= s.length() || s.charAt(i[0]) != ':') throw new IllegalArgumentException("Expected ':'.");
                i[0]++;
                o.put(k, value(s, i, depth + 1));
                ws(s, i);
                if (i[0] < s.length() && s.charAt(i[0]) == ',') { i[0]++; continue; }
                if (i[0] < s.length() && s.charAt(i[0]) == '}') { i[0]++; return o; }
                throw new IllegalArgumentException("Expected ',' or '}'.");
            }
        }
        if (c == '[') {
            List<Object> a = new ArrayList<>();
            i[0]++;
            ws(s, i);
            if (i[0] < s.length() && s.charAt(i[0]) == ']') { i[0]++; return a; }
            while (true) {
                a.add(value(s, i, depth + 1));
                ws(s, i);
                if (i[0] < s.length() && s.charAt(i[0]) == ',') { i[0]++; continue; }
                if (i[0] < s.length() && s.charAt(i[0]) == ']') { i[0]++; return a; }
                throw new IllegalArgumentException("Expected ',' or ']'.");
            }
        }
        if (c == '"') return str(s, i);
        if (s.startsWith("true", i[0])) { i[0] += 4; return Boolean.TRUE; }
        if (s.startsWith("false", i[0])) { i[0] += 5; return Boolean.FALSE; }
        if (s.startsWith("null", i[0])) { i[0] += 4; return null; }
        int start = i[0];
        while (i[0] < s.length() && "+-0123456789.eE".indexOf(s.charAt(i[0])) >= 0) i[0]++;
        if (start == i[0]) throw new IllegalArgumentException("Unexpected character.");
        return Double.parseDouble(s.substring(start, i[0]));
    }

    private static String str(String s, int[] i) {
        if (i[0] >= s.length() || s.charAt(i[0]) != '"') throw new IllegalArgumentException("Expected a string.");
        i[0]++;
        StringBuilder sb = new StringBuilder();
        while (i[0] < s.length() && s.charAt(i[0]) != '"') {
            char c = s.charAt(i[0]++);
            if (c != '\\') { sb.append(c); continue; }
            if (i[0] >= s.length()) break;
            char e = s.charAt(i[0]++);
            switch (e) {
                case '"': sb.append('"'); break;
                case '\\': sb.append('\\'); break;
                case '/': sb.append('/'); break;
                case 'b': sb.append('\b'); break;
                case 'f': sb.append('\f'); break;
                case 'n': sb.append('\n'); break;
                case 'r': sb.append('\r'); break;
                case 't': sb.append('\t'); break;
                case 'u':
                    if (i[0] + 4 > s.length()) throw new IllegalArgumentException("Bad escape.");
                    sb.append((char) Integer.parseInt(s.substring(i[0], i[0] + 4), 16));
                    i[0] += 4;
                    break;
                default: throw new IllegalArgumentException("Bad escape.");
            }
        }
        if (i[0] >= s.length()) throw new IllegalArgumentException("Unterminated string.");
        i[0]++;
        return sb.toString();
    }

    static String quote(String s) {
        if (s == null) return "null";
        StringBuilder sb = new StringBuilder("\"");
        for (int k = 0; k < s.length(); k++) {
            char c = s.charAt(k);
            if (c == '"') sb.append("\\\"");
            else if (c == '\\') sb.append("\\\\");
            else if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
            else sb.append(c);
        }
        return sb.append('"').toString();
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> obj(Object o, String key) {
        if (!(o instanceof Map)) return null;
        Object v = ((Map<String, Object>) o).get(key);
        return v instanceof Map ? (Map<String, Object>) v : null;
    }

    @SuppressWarnings("unchecked")
    static String str(Object o, String key) {
        if (!(o instanceof Map)) return null;
        Object v = ((Map<String, Object>) o).get(key);
        return v instanceof String ? (String) v : null;
    }

    @SuppressWarnings("unchecked")
    static Double num(Object o, String key) {
        if (!(o instanceof Map)) return null;
        Object v = ((Map<String, Object>) o).get(key);
        return v instanceof Double ? (Double) v : null;
    }

    static boolean isTrue(Object o, String key) {
        return Boolean.TRUE.equals(bool(o, key));
    }

    @SuppressWarnings("unchecked")
    static Boolean bool(Object o, String key) {
        if (!(o instanceof Map)) return null;
        Object v = ((Map<String, Object>) o).get(key);
        return v instanceof Boolean ? (Boolean) v : null;
    }
}
