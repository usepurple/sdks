package dev.usepurple;

import java.time.Instant;

public final class Usage {
    final Long limit;
    final long used;
    final Long left;
    final Instant resetsAt;

    Usage(Long limit, long used, Long left, Instant resetsAt) { this.limit = limit; this.used = used; this.left = left; this.resetsAt = resetsAt; }

    public Long getLimit() { return limit; }
    public long getUsed() { return used; }
    public Long getLeft() { return left; }
    public Instant getResetsAt() { return resetsAt; }
}
