package dev.usepurple;

public final class UsageResult {
    final boolean ok;
    final String errorCode;
    final String message;
    final Usage usage;

    UsageResult(boolean ok, String errorCode, String message, Usage usage) { this.ok = ok; this.errorCode = errorCode; this.message = message; this.usage = usage; }

    public boolean isOk() { return ok; }
    public String getErrorCode() { return errorCode; }
    public String getMessage() { return message; }
    public Usage getUsage() { return usage; }
}
