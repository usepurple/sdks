package dev.usepurple;

public final class UpdateCheck {
    boolean available;
    Update update;
    String channel = "stable";
    boolean betaAllowed;
    String blockedVersion;
    String blockedMessage;
    String error;

    UpdateCheck() {}

    public boolean isAvailable() { return available; }
    public Update getUpdate() { return update; }
    public String getChannel() { return channel; }
    public boolean isBetaAllowed() { return betaAllowed; }
    public String getBlockedVersion() { return blockedVersion; }
    public String getBlockedMessage() { return blockedMessage; }
    public String getError() { return error; }
}
