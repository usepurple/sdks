package dev.usepurple;

public interface Store {
    String read();
    void write(String text);
    void remove();
}
