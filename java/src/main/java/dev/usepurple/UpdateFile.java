package dev.usepurple;

public final class UpdateFile {
    String url = "";
    String filename = "";
    long size;
    String sha256 = "";
    String edSignature;
    String platform;
    String arch;
    String minOs;

    public UpdateFile(String url, String sha256) { this.url = url; this.sha256 = sha256; }
    UpdateFile() {}

    public String getUrl() { return url; }
    public String getFilename() { return filename; }
    public long getSize() { return size; }
    public String getSha256() { return sha256; }
    public String getEdSignature() { return edSignature; }
    public String getPlatform() { return platform; }
    public String getArch() { return arch; }
    public String getMinOs() { return minOs; }
}
