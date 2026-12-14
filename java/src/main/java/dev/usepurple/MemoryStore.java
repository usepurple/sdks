package dev.usepurple;

public final class MemoryStore implements Store {
    private volatile String text;

    public String read() { return text; }
    public void write(String t) { text = t; }
    public void remove() { text = null; }
}
