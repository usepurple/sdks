package dev.usepurple;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermission;
import java.util.EnumSet;

public final class FileStore implements Store {
    private final File file;

    public FileStore(File file) { this.file = file; }
    public FileStore(String path) { this(new File(path)); }

    public File getFile() { return file; }

    public String read() {
        try { return new String(Files.readAllBytes(file.toPath()), StandardCharsets.UTF_8); } catch (Exception e) { return null; }
    }

    public void write(String text) {
        try {
            File dir = file.getAbsoluteFile().getParentFile();
            if (dir != null) dir.mkdirs();
            File tmp = new File(file.getPath() + ".tmp");
            Files.write(tmp.toPath(), text.getBytes(StandardCharsets.UTF_8));
            try { Files.setPosixFilePermissions(tmp.toPath(), EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE)); } catch (Exception e) { }
            Files.move(tmp.toPath(), file.toPath(), StandardCopyOption.REPLACE_EXISTING);
        } catch (IOException e) {
            throw new IllegalStateException("purple: couldn't save the license state to " + file, e);
        }
    }

    public void remove() { file.delete(); }
}
