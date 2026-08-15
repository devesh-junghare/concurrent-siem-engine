package siem;

import java.util.Iterator;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedDeque;

/**
 * In-memory sliding time-window store.
 *
 * For every user we keep a ConcurrentLinkedDeque of recent LogEvents.
 * Every insert opportunistically evicts entries older than the configured
 * window so memory stays bounded regardless of how long the SIEM runs
 * (this is what makes it a genuine "sliding window", not just a growing log).
 *
 * ConcurrentHashMap + ConcurrentLinkedDeque gives us lock-free reads and
 * fine-grained per-user contention instead of one big global lock.
 */
public class SlidingWindowStore {

    private final long windowMillis;
    private final ConcurrentHashMap<String, ConcurrentLinkedDeque<LogEvent>> byUser = new ConcurrentHashMap<>();

    public SlidingWindowStore(long windowMillis) {
        this.windowMillis = windowMillis;
    }

    public void add(LogEvent event) {
        ConcurrentLinkedDeque<LogEvent> deque =
                byUser.computeIfAbsent(event.getUser(), k -> new ConcurrentLinkedDeque<>());
        deque.addLast(event);
        evictOld(deque, event.getTimestampMillis());
    }

    /** Count events of a given type for a user within the sliding window, ending "now". */
    public int countRecent(String user, LogEvent.Type type, long now) {
        ConcurrentLinkedDeque<LogEvent> deque = byUser.get(user);
        if (deque == null) return 0;
        int count = 0;
        for (LogEvent e : deque) {
            if (now - e.getTimestampMillis() <= windowMillis && e.getType() == type) {
                count++;
            }
        }
        return count;
    }

    private void evictOld(ConcurrentLinkedDeque<LogEvent> deque, long now) {
        Iterator<LogEvent> it = deque.iterator();
        while (it.hasNext()) {
            LogEvent oldest = it.next();
            if (now - oldest.getTimestampMillis() > windowMillis * 3) {
                // keep a slightly larger buffer (3x window) so the Rules Engine's
                // second-stage lookback (lateral movement) still has data to see
                it.remove();
            } else {
                break; // deque is time-ordered, so we can stop early
            }
        }
    }

    public int totalTrackedUsers() {
        return byUser.size();
    }

    public int totalBufferedEvents() {
        int total = 0;
        for (Map.Entry<String, ConcurrentLinkedDeque<LogEvent>> e : byUser.entrySet()) {
            total += e.getValue().size();
        }
        return total;
    }
}
