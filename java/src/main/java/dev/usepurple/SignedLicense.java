package dev.usepurple;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;

public final class SignedLicense {
    private final Map<String, Object> raw;

    SignedLicense(Map<String, Object> raw) { this.raw = Collections.unmodifiableMap(raw); }

    public Map<String, Object> getRaw() { return raw; }
    public String getLicenseId() { return Json.str(raw, "license_id"); }
    public String getProductId() { return Json.str(raw, "product_id"); }
    public String getTierId() { return Json.str(raw, "tier_id"); }
    public String getTier() { return Json.str(raw, "tier"); }
    public List<String> getFeatures() {
        List<String> list = new ArrayList<>();
        Object f = raw.get("features");
        if (f instanceof List) for (Object x : (List<?>) f) if (x instanceof String) list.add((String) x);
        return Collections.unmodifiableList(list);
    }
    public String getStatus() { return Json.str(raw, "status"); }
    public boolean isValid() { return Json.isTrue(raw, "valid"); }
    public String getInstanceId() { return Json.str(raw, "instance_id"); }
    public String getDevice() { return Json.str(raw, "device"); }
    public Integer getActivationLimit() { return integer("activation_limit"); }
    public int getActivationUsage() { Integer n = integer("activation_usage"); return n == null ? 0 : n; }
    public Instant getExpiresAt() { return date(Json.str(raw, "expires_at")); }
    public Integer getLaunchLimit() { return integer("launch_limit"); }
    public Integer getLaunchesLeft() { return integer("launches_left"); }
    public Instant getCheckedAt() { return date(Json.str(raw, "checked_at")); }
    public Instant getValidUntil() { return date(Json.str(raw, "valid_until")); }
    public boolean isTestMode() { return Json.isTrue(raw, "test_mode"); }
    public boolean isFloating() { return Json.isTrue(raw, "floating"); }
    public Instant getLeaseExpiresAt() { return date(Json.str(raw, "lease_expires_at")); }
    public Integer getHeartbeatSeconds() { return integer("heartbeat_seconds"); }
    public String getErrorCode() { return Json.str(raw, "error_code"); }
    public boolean isTrial() { return Json.isTrue(raw, "trial"); }
    public Long getUsageLimit() { return whole("usage_limit"); }
    public long getUsageUsed() { Long n = whole("usage_used"); return n == null ? 0 : n; }
    public Long getUsageLeft() { return whole("usage_left"); }
    public String getUsagePeriod() { return Json.str(raw, "usage_period"); }
    public Instant getUsageResetsAt() { return date(Json.str(raw, "usage_resets_at")); }

    private Integer integer(String key) { Double d = Json.num(raw, key); return d == null ? null : d.intValue(); }
    private Long whole(String key) { Double d = Json.num(raw, key); return d == null ? null : d.longValue(); }

    static Instant date(String s) {
        if (s == null) return null;
        try { return Instant.parse(s); } catch (Exception e) { }
        try { return OffsetDateTime.parse(s).toInstant(); } catch (Exception e) { return null; }
    }
}
