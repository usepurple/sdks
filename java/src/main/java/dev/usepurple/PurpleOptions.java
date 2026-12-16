package dev.usepurple;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.function.Supplier;

public final class PurpleOptions {
    String productId = "";
    List<String> publicKeys = new ArrayList<>();
    String appVersion = "";
    String appReleasedAt;
    String apiBase = "https://api.usepurple.dev";
    String deviceName;
    Store store;
    Duration timeout = Duration.ofSeconds(10);
    Supplier<Instant> now;
    String machineId;
    String proxy;
    boolean managedKey = true;
    boolean integrityCheck = true;
    boolean vmCheck = true;
    String vendor;
    String appName;
    String bundleId;
    boolean heartbeat = true;
    String platform;
    Supplier<String> integrityReport;
    String codeFile;
    boolean antiDebug;

    public PurpleOptions productId(String v) { productId = v; return this; }
    public PurpleOptions publicKeys(String... v) { publicKeys = new ArrayList<>(Arrays.asList(v)); return this; }
    public PurpleOptions publicKeys(List<String> v) { publicKeys = new ArrayList<>(v); return this; }
    public PurpleOptions appVersion(String v) { appVersion = v; return this; }
    public PurpleOptions appReleasedAt(String v) { appReleasedAt = v; return this; }
    public PurpleOptions apiBase(String v) { apiBase = v; return this; }
    public PurpleOptions deviceName(String v) { deviceName = v; return this; }
    public PurpleOptions store(Store v) { store = v; return this; }
    public PurpleOptions timeout(Duration v) { timeout = v; return this; }
    public PurpleOptions now(Supplier<Instant> v) { now = v; return this; }
    public PurpleOptions machineId(String v) { machineId = v; return this; }
    public PurpleOptions proxy(String v) { proxy = v; return this; }
    public PurpleOptions managedKey(boolean v) { managedKey = v; return this; }
    public PurpleOptions integrityCheck(boolean v) { integrityCheck = v; return this; }
    public PurpleOptions vmCheck(boolean v) { vmCheck = v; return this; }
    public PurpleOptions vendor(String v) { vendor = v; return this; }
    public PurpleOptions appName(String v) { appName = v; return this; }
    public PurpleOptions bundleId(String v) { bundleId = v; return this; }
    public PurpleOptions heartbeat(boolean v) { heartbeat = v; return this; }
    public PurpleOptions platform(String v) { platform = v; return this; }
    public PurpleOptions integrityReport(Supplier<String> v) { integrityReport = v; return this; }
    public PurpleOptions codeFile(String v) { codeFile = v; return this; }
    public PurpleOptions antiDebug(boolean v) { antiDebug = v; return this; }

    public String getProductId() { return productId; }
    public List<String> getPublicKeys() { return publicKeys; }
    public String getAppVersion() { return appVersion; }
    public String getApiBase() { return apiBase; }
    public Store getStore() { return store; }
}
