package dev.usepurple;

public final class Bundle {
    final String id;
    final String name;
    final String tierId;
    final String tier;

    Bundle(String id, String name, String tierId, String tier) { this.id = id; this.name = name; this.tierId = tierId; this.tier = tier; }

    public String getId() { return id; }
    public String getName() { return name; }
    public String getTierId() { return tierId; }
    public String getTier() { return tier; }
}
