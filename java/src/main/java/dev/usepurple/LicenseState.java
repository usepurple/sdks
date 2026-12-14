package dev.usepurple;

import java.time.Instant;

public final class LicenseState {
    boolean valid;
    LicenseReason reason = LicenseReason.NONE;
    String message;
    boolean offline;
    SignedLicense license;
    String licenseKey;
    String registrationUrl;
    String errorCode;

    LicenseState() {}

    public boolean isValid() { return valid; }
    public LicenseReason getReason() { return reason; }
    public String getMessage() { return message; }
    public boolean isOffline() { return offline; }
    public SignedLicense getLicense() { return license; }
    public Instant getValidUntil() { return license == null ? null : license.getValidUntil(); }
    public String getLicenseKey() { return licenseKey; }
    public String getRegistrationUrl() { return registrationUrl; }
    public String getErrorCode() { return errorCode; }
}
