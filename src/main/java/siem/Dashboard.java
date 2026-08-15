package siem;

import java.time.format.DateTimeFormatter;
import java.time.ZoneId;
import java.util.List;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Dedicated rendering thread. Wakes up on a fixed interval, snapshots all
 * the concurrent metrics/state structures (never blocking producers or
 * workers), and repaints an ANSI console dashboard in place.
 */
public class Dashboard implements Runnable {

    // ANSI escape codes
    private static final String RESET = "\u001B[0m";
    private static final String BOLD = "\u001B[1m";
    private static final String DIM = "\u001B[2m";
    private static final String RED = "\u001B[31m";
    private static final String GREEN = "\u001B[32m";
    private static final String YELLOW = "\u001B[33m";
    private static final String BLUE = "\u001B[34m";
    private static final String MAGENTA = "\u001B[35m";
    private static final String CYAN = "\u001B[36m";
    private static final String WHITE = "\u001B[37m";
    private static final String CLEAR_SCREEN = "\u001B[H\u001B[2J";

    private final BlockingQueue<String> rawQueue;
    private final SlidingWindowStore windowStore;
    private final RulesEngine rulesEngine;
    private final AlertManager alertManager;
    private final AtomicBoolean running;
    private final AtomicLong generatedCount;
    private final AtomicLong processedCount;
    private final AtomicLong malformedCount;
    private final long refreshMillis;
    private final long startTime = System.currentTimeMillis();

    private long lastProcessed = 0;
    private long lastSampleTime = startTime;

    public Dashboard(BlockingQueue<String> rawQueue,
                      SlidingWindowStore windowStore,
                      RulesEngine rulesEngine,
                      AlertManager alertManager,
                      AtomicBoolean running,
                      AtomicLong generatedCount,
                      AtomicLong processedCount,
                      AtomicLong malformedCount,
                      long refreshMillis) {
        this.rawQueue = rawQueue;
        this.windowStore = windowStore;
        this.rulesEngine = rulesEngine;
        this.alertManager = alertManager;
        this.running = running;
        this.generatedCount = generatedCount;
        this.processedCount = processedCount;
        this.malformedCount = malformedCount;
        this.refreshMillis = refreshMillis;
    }

    @Override
    public void run() {
        try {
            while (running.get()) {
                render();
                Thread.sleep(refreshMillis);
            }
            render(); // final paint after shutdown signal
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private void render() {
        long now = System.currentTimeMillis();
        long processedNow = processedCount.get();
        double intervalSec = Math.max(0.001, (now - lastSampleTime) / 1000.0);
        double throughput = (processedNow - lastProcessed) / intervalSec;
        lastProcessed = processedNow;
        lastSampleTime = now;

        long uptimeSec = (now - startTime) / 1000;
        Runtime rt = Runtime.getRuntime();
        long usedMb = (rt.totalMemory() - rt.freeMemory()) / (1024 * 1024);
        long maxMb = rt.maxMemory() / (1024 * 1024);

        StringBuilder sb = new StringBuilder();
        sb.append(CLEAR_SCREEN);
        sb.append(BOLD).append(CYAN)
          .append("╔══════════════════════════════════════════════════════════════════╗\n")
          .append("║        CONCURRENT SIEM CORE  —  LIVE THREAT DASHBOARD               ║\n")
          .append("╚══════════════════════════════════════════════════════════════════╝\n")
          .append(RESET);

        sb.append(DIM).append("Uptime: ").append(uptimeSec).append("s   ")
          .append("Refresh: ").append(refreshMillis).append("ms").append(RESET).append("\n\n");

        // --- Throughput / Pipeline health ---
        sb.append(BOLD).append(WHITE).append("PIPELINE\n").append(RESET);
        sb.append(String.format("  %-22s %s%,10.1f ev/s%s%n", "Live throughput:", GREEN, throughput, RESET));
        sb.append(String.format("  %-22s %,10d%n", "Generated (total):", generatedCount.get()));
        sb.append(String.format("  %-22s %,10d%n", "Processed (total):", processedCount.get()));
        sb.append(String.format("  %-22s %s%,10d%s%n", "Malformed dropped:", malformedCount.get() > 0 ? YELLOW : DIM, malformedCount.get(), RESET));
        sb.append(String.format("  %-22s %,10d%n", "Raw queue depth:", rawQueue.size()));
        sb.append(String.format("  %-22s %,10d%n", "Events evaluated (DFA):", rulesEngine.getEventsEvaluated()));
        sb.append("\n");

        // --- Memory / windowing ---
        sb.append(BOLD).append(WHITE).append("MEMORY / SLIDING WINDOW\n").append(RESET);
        sb.append(String.format("  %-22s %,10d MB / %,d MB%n", "Heap used/max:", usedMb, maxMb));
        sb.append(String.format("  %-22s %,10d%n", "Users tracked:", windowStore.totalTrackedUsers()));
        sb.append(String.format("  %-22s %,10d%n", "Buffered events:", windowStore.totalBufferedEvents()));
        sb.append("\n");

        // --- Per-user threat state (the DFA states) ---
        sb.append(BOLD).append(WHITE).append("USER THREAT STATES\n").append(RESET);
        Map<String, RulesEngine.State> states = rulesEngine.snapshotStates();
        if (states.isEmpty()) {
            sb.append(DIM).append("  (no users observed yet)\n").append(RESET);
        } else {
            for (Map.Entry<String, RulesEngine.State> e : states.entrySet()) {
                sb.append("  ").append(String.format("%-14s", e.getKey())).append(stateBadge(e.getValue())).append("\n");
            }
        }
        sb.append("\n");

        // --- Active alerts ---
        sb.append(BOLD).append(WHITE).append("ALERT FEED  ").append(RESET)
          .append(DIM).append("(total fired: ").append(alertManager.totalFired()).append(")\n").append(RESET);

        List<Alert> alerts = alertManager.snapshot(8);
        if (alerts.isEmpty()) {
            sb.append(DIM).append("  No alerts yet — monitoring...\n").append(RESET);
        } else {
            DateTimeFormatter fmt = DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneId.systemDefault());
            for (Alert a : alerts) {
                String color = severityColor(a.getSeverity());
                sb.append("  ").append(DIM).append(fmt.format(a.getFiredAt())).append(RESET)
                  .append("  ").append(color).append(BOLD)
                  .append(String.format("%-8s", a.getSeverity())).append(RESET)
                  .append(color).append(a.getUser()).append(RESET)
                  .append("  ").append(a.getMessage()).append("\n");
            }
        }

        System.out.print(sb);
        System.out.flush();
    }

    private String stateBadge(RulesEngine.State state) {
        return switch (state) {
            case IDLE -> GREEN + "● IDLE" + RESET;
            case BRUTE_FORCE_CONFIRMED -> YELLOW + "▲ BRUTE_FORCE_CONFIRMED" + RESET;
            case COMPROMISED -> RED + BOLD + "■ COMPROMISED (LATERAL MOVEMENT)" + RESET;
        };
    }

    private String severityColor(Alert.Severity severity) {
        return switch (severity) {
            case LOW -> BLUE;
            case MEDIUM -> YELLOW;
            case HIGH -> MAGENTA;
            case CRITICAL -> RED;
        };
    }
}
