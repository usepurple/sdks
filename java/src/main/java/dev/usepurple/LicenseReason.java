package dev.usepurple;

import java.util.Locale;

public enum LicenseReason {
    NONE, NO_LICENSE, NOT_ACTIVATED, EXPIRED, DISABLED, WRONG_PRODUCT, WRONG_DEVICE, OFFLINE_TOO_LONG, CLOCK_CHANGED,
    BAD_SIGNATURE, SERVER, NO_SEATS, WRONG_VERSION, NO_LAUNCHES, ACTIVATION_LIMIT, TAMPERED, VM_LIMIT;

    public String code() { return this == NONE ? "" : name().toLowerCase(Locale.ROOT); }
}
