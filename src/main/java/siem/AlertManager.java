package siem;

import java.util.Deque;
import java.util.List;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Thread-safe sink for alerts fired by the RulesEngine. Multiple worker
 * threads can raise alerts concurrently; a single Dashboard thread reads
 * them. Backed by ConcurrentLinkedDeque, a lock-free, non-blocking
 * multi-producer/multi-consumer structure.
 */
public class AlertManager {

    private final Deque<Alert> recentAlerts = new ConcurrentLinkedDeque<>();
    private final AtomicLong totalAlertsFired = new AtomicLong(0);
    private static final int MAX_RETAINED = 50;

    public void raise(Alert alert) {
        recentAlerts.addFirst(alert);
        totalAlertsFired.incrementAndGet();
        // trim ring-buffer style so memory stays bounded
        while (recentAlerts.size() > MAX_RETAINED) {
            recentAlerts.removeLast();
        }
    }

    public List<Alert> snapshot(int limit) {
        return recentAlerts.stream().limit(limit).toList();
    }

    public long totalFired() {
        return totalAlertsFired.get();
    }
}
