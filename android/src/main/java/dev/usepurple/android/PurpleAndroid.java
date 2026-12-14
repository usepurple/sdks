package dev.usepurple.android;

import android.annotation.SuppressLint;
import android.content.Context;
import android.os.Build;
import android.provider.Settings;
import dev.usepurple.FileStore;
import dev.usepurple.PurpleClient;
import dev.usepurple.PurpleOptions;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.security.MessageDigest;

public final class PurpleAndroid {
    private PurpleAndroid() {}

    public static PurpleClient create(Context context, PurpleOptions options) {
        return new PurpleClient(configure(context, options));
    }

    public static PurpleOptions configure(Context context, PurpleOptions options) {
        Context app = context.getApplicationContext() != null ? context.getApplicationContext() : context;
        if (options.getStore() == null) options.store(new FileStore(new File(app.getNoBackupFilesDir(), "purple" + File.separator + safe(options.getProductId()) + ".json")));
        options.machineId(machineId(app));
        options.deviceName(deviceName());
        options.platform("android");
        options.managedKey(false);
        final String apk = app.getApplicationInfo().sourceDir;
        options.integrityReport(() -> report(apk));
        return options;
    }

    @SuppressLint("HardwareIds")
    public static String machineId(Context context) {
        String id = Settings.Secure.getString(context.getContentResolver(), Settings.Secure.ANDROID_ID);
        return id != null && !id.isEmpty() ? "android:" + id : "android:" + context.getPackageName() + ":" + Build.FINGERPRINT;
    }

    public static String deviceName() {
        String maker = Build.MANUFACTURER == null ? "" : Build.MANUFACTURER.trim();
        String model = Build.MODEL == null ? "" : Build.MODEL.trim();
        if (model.toLowerCase().startsWith(maker.toLowerCase())) return model.isEmpty() ? "Android device" : model;
        String name = (maker + " " + model).trim();
        return name.isEmpty() ? "Android device" : name;
    }

    private static volatile String memo;

    static String report(String apk) {
        String r = memo;
        if (r != null) return r;
        String sha = null;
        if (apk != null) {
            try (InputStream in = new FileInputStream(apk)) {
                MessageDigest d = MessageDigest.getInstance("SHA-256");
                byte[] buf = new byte[65536];
                int n;
                while ((n = in.read(buf)) > 0) d.update(buf, 0, n);
                StringBuilder sb = new StringBuilder();
                for (byte b : d.digest()) sb.append(String.format("%02x", b & 0xff));
                sha = sb.toString();
            } catch (Exception e) {
                sha = null;
            }
        }
        r = "{\"v\":1,\"os\":\"android\",\"signed\":null,\"signer\":null,\"sha256\":" + (sha == null ? "null" : "\"" + sha + "\"") + "}";
        memo = r;
        return r;
    }

    private static String safe(String productId) {
        StringBuilder s = new StringBuilder();
        for (char c : productId.toCharArray()) s.append(Character.isLetterOrDigit(c) || c == '.' || c == '-' || c == '_' ? c : '_');
        return s.toString();
    }
}
