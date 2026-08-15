package siem;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * The detection core.
 *
 * This is a genuine deterministic finite automaton: for each user we track
 * exactly one of a fixed set of states, and every incoming event is a
 * deterministic transition function State x Event -> State (with an
 * optional Alert side-effect). There is no ambiguity or backtracking -
 * exactly one next state exists for any (state, event) pair.
 *
 * States:
 *   IDLE                 -> normal, nothing suspicious observed recently
 *   BRUTE_FORCE_CONFIRMED-> >= THRESHOLD auth failures seen inside BRUTE_FORCE_WINDOW_MS
 *   COMPROMISED           -> brute force was followed by a FILE_DOWNLOAD from a
 *                            DIFFERENT source IP inside LATERAL_MOVEMENT_WINDOW_MS
 *                            (classic "credential stuffing -> stolen session used
 *                            elsewhere" lateral movement signature)
 *
 * Concurrency model: one UserState object per user, guarded by its own
 * intrinsic lock. This gives fine-grained locking - threads evaluating
 * events for different users never contend with each other, only threads
 * racing on the SAME user's state do, which is both correct and necessary
 * (a DFA transition must be atomic).
 */
public class RulesEngine {

    public enum State { IDLE, BRUTE_FORCE_CONFIRMED, COMPROMISED }

    private static final int BRUTE_FORCE_THRESHOLD = 5;
    private static final long BRUTE_FORCE_WINDOW_MS = 10_000;      // 5 failures within 10s
    private static final long LATERAL_MOVEMENT_WINDOW_MS = 30_000; // download must follow within 30s
    private static final long COOLDOWN_MS = 20_000;                // how long COMPROMISED stays "active" on the dashboard

    private static final class UserState {
        volatile State state = State.IDLE;
        final Deque<LogEvent> recentFailures = new ArrayDeque<>();
        volatile String bruteForceIp = null;
        volatile long confirmedAt = 0L;
        volatile long compromisedAt = 0L;
    }

    private final ConcurrentHashMap<String, UserState> userStates = new ConcurrentHashMap<>();
    private final AlertManager alertManager;
    private final AtomicLong eventsEvaluated = new AtomicLong(0);

    public RulesEngine(AlertManager alertManager) {
        this.alertManager = alertManager;
    }

    /** Entry point: called by every ingestion worker thread for every parsed event. */
    public void evaluate(LogEvent event) {
        eventsEvaluated.incrementAndGet();
        UserState us = userStates.computeIfAbsent(event.getUser(), k -> new UserState());

        synchronized (us) {
            switch (event.getType()) {
                case AUTH_FAILURE -> onAuthFailure(us, event);
                case FILE_DOWNLOAD -> onFileDownload(us, event);
                default -> maybeExpireCompromised(us, event.getTimestampMillis());
            }
        }
    }

    private void onAuthFailure(UserState us, LogEvent event) {
        long now = event.getTimestampMillis();

        us.recentFailures.addLast(event);
        while (!us.recentFailures.isEmpty()
                && now - us.recentFailures.peekFirst().getTimestampMillis() > BRUTE_FORCE_WINDOW_MS) {
            us.recentFailures.removeFirst();
        }

        if (us.state == State.IDLE && us.recentFailures.size() >= BRUTE_FORCE_THRESHOLD) {
            us.state = State.BRUTE_FORCE_CONFIRMED;
            us.confirmedAt = now;
            us.bruteForceIp = event.getSourceIp();

            alertManager.raise(new Alert(
                    Alert.Severity.MEDIUM,
                    event.getUser(),
                    "Brute-force detected: " + us.recentFailures.size() + " AUTH_FAILURE events from "
                            + us.bruteForceIp + " within " + (BRUTE_FORCE_WINDOW_MS / 1000) + "s"
            ));
        }
    }

    private void onFileDownload(UserState us, LogEvent event) {
        long now = event.getTimestampMillis();
        maybeExpireCompromised(us, now);

        if (us.state == State.BRUTE_FORCE_CONFIRMED) {
            boolean withinWindow = (now - us.confirmedAt) <= LATERAL_MOVEMENT_WINDOW_MS;
            boolean differentIp = !event.getSourceIp().equals(us.bruteForceIp);

            if (withinWindow && differentIp) {
                us.state = State.COMPROMISED;
                us.compromisedAt = now;
                alertManager.raise(new Alert(
                        Alert.Severity.CRITICAL,
                        event.getUser(),
                        "Lateral movement detected: FILE_DOWNLOAD (" + event.getDetail() + ") from "
                                + event.getSourceIp() + " (different from brute-force origin "
                                + us.bruteForceIp + ") right after credential compromise"
                ));
            } else if (!withinWindow) {
                // brute force window expired without follow-up -> stand down
                us.state = State.IDLE;
                us.recentFailures.clear();
            }
        }
    }

    private void maybeExpireCompromised(UserState us, long now) {
        if (us.state == State.COMPROMISED && now - us.compromisedAt > COOLDOWN_MS) {
            us.state = State.IDLE;
            us.recentFailures.clear();
        }
        if (us.state == State.BRUTE_FORCE_CONFIRMED && now - us.confirmedAt > LATERAL_MOVEMENT_WINDOW_MS) {
            us.state = State.IDLE;
            us.recentFailures.clear();
        }
    }

    public State currentStateOf(String user) {
        UserState us = userStates.get(user);
        return us == null ? State.IDLE : us.state;
    }

    public java.util.Map<String, State> snapshotStates() {
        java.util.Map<String, State> snapshot = new java.util.TreeMap<>();
        userStates.forEach((user, us) -> snapshot.put(user, us.state));
        return snapshot;
    }

    public long getEventsEvaluated() {
        return eventsEvaluated.get();
    }
}
