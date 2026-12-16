package dev.usepurple;

import java.nio.charset.StandardCharsets;

final class Table {
    static final String API = reveal("33ba8df4f3037ae888bc925b852a69a4de8c9918f52721d28f");
    static final String LICENSES = reveal("74b8c8abec5036a287bf9e06df");
    static final String TRIALS = reveal("74b8c8abf44b3ca685bfd40684387ea0");
    static final String UPDATES = reveal("74b8c8abf54931a69da988");
    static final String DEVICE = reveal("2bbb8bf4ec5c78a38cba921695747ae591");
    static final String CHECKPOINT = reveal("2bbb8bf4ec5c78a481a9981e803665badfd39f45aa");

    private Table() { }

    static String reveal(String hex) {
        int[] k = { 0x5b, 0xe1, 0xa7, 0x09, 0x3c, 0xd2, 0x4f, 0x8e, 0x91, 0x6b, 0x2d, 0x70, 0xc4, 0x3a, 0x9e, 0x15 };
        byte[] b = new byte[hex.length() / 2];
        for (int i = 0; i < b.length; i++)
            b[i] = (byte) (Integer.parseInt(hex.substring(i * 2, i * 2 + 2), 16) ^ k[i % k.length] ^ ((i * 47) & 0xff));
        return new String(b, StandardCharsets.UTF_8);
    }
}
