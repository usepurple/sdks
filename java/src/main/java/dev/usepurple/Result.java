package dev.usepurple;

public final class Result {
    final boolean ok;
    final String message;

    Result(boolean ok, String message) { this.ok = ok; this.message = message; }

    public boolean isOk() { return ok; }
    public String getMessage() { return message; }
}
