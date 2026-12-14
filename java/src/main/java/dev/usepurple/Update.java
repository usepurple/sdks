package dev.usepurple;

public final class Update {
    String version = "";
    String build;
    String channel = "stable";
    String releasedAt;
    String notes = "";
    String notesHtml = "";
    String install = "in_app";
    String pageUrl;
    boolean critical;
    UpdateFile file;

    public Update(String version, UpdateFile file) { this.version = version; this.file = file; }
    Update() {}

    public String getVersion() { return version; }
    public String getBuild() { return build; }
    public String getChannel() { return channel; }
    public String getReleasedAt() { return releasedAt; }
    public String getNotes() { return notes; }
    public String getNotesHtml() { return notesHtml; }
    public String getInstall() { return install; }
    public String getPageUrl() { return pageUrl; }
    public boolean isCritical() { return critical; }
    public UpdateFile getFile() { return file; }
}
