package siem;

import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Wires together the whole SIEM core:
 *
 *   LogGenerator (1 producer thread)
 *        │  raw JSON strings
 *        ▼
 *   BlockingQueue<String>  (bounded, backpressure-capable hand-off)
 *        │
 *        ▼
 *   IngestionPipeline (fixed ExecutorService thread pool)
 *        │  parses JSON -> LogEvent
 *        ├──> SlidingWindowStore   (bounded per-user recent history)
 *        └──> RulesEngine (DFA)    (stateful attack-pattern detection)
 *                    │
 *                    ▼
 *              AlertManager (lock-free alert sink)
 *                    │
 *                    ▼
 *              Dashboard thread (ANSI console render loop)
 *
 * Run duration and worker-pool size are configurable via CLI args:
 *   java -cp out siem.Main [durationSeconds] [workerThreads]
 */
public class Main {

    public static void main(String[] args) throws InterruptedException {
        int durationSeconds = args.length > 0 ? Integer.parseInt(args[0]) : 45;
        int workerThreads = args.length > 1 ? Integer.parseInt(args[1]) : Runtime.getRuntime().availableProcessors();

        BlockingQueue<String> rawQueue = new ArrayBlockingQueue<>(10_000);
        SlidingWindowStore windowStore = new SlidingWindowStore(10_000); // 10s sliding window
        AlertManager alertManager = new AlertManager();
        RulesEngine rulesEngine = new RulesEngine(alertManager);

        AtomicBoolean running = new AtomicBoolean(true);
        AtomicLong generatedCount = new AtomicLong(0);
        AtomicLong processedCount = new AtomicLong(0);
        AtomicLong malformedCount = new AtomicLong(0);

        ExecutorService ingestionPool = Executors.newFixedThreadPool(workerThreads, namedThreadFactory("ingest-worker"));
        Thread generatorThread = new Thread(
                new LogGenerator(rawQueue, running, generatedCount), "log-generator");
        Thread dashboardThread = new Thread(
                new Dashboard(rawQueue, windowStore, rulesEngine, alertManager, running,
                        generatedCount, processedCount, malformedCount, 500),
                "dashboard");

        IngestionPipeline pipeline = new IngestionPipeline(
                rawQueue, ingestionPool, workerThreads, windowStore, rulesEngine,
                running, processedCount, malformedCount);

        // Graceful shutdown on Ctrl+C
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            running.set(false);
            ingestionPool.shutdown();
        }));

        System.out.println("Starting SIEM core with " + workerThreads + " ingestion workers for "
                + durationSeconds + "s ... (Ctrl+C to stop early)");
        Thread.sleep(800);

        generatorThread.start();
        pipeline.start();
        dashboardThread.start();

        Thread.sleep(durationSeconds * 1000L);

        // Orderly shutdown: stop producing, let queue drain, stop workers, final dashboard paint
        running.set(false);
        generatorThread.join(2000);
        ingestionPool.shutdown();
        ingestionPool.awaitTermination(5, TimeUnit.SECONDS);
        dashboardThread.join(2000);

        System.out.println("\nShutdown complete. Processed " + processedCount.get()
                + " events, fired " + alertManager.totalFired() + " alerts.");
    }

    private static java.util.concurrent.ThreadFactory namedThreadFactory(String prefix) {
        AtomicLong counter = new AtomicLong(0);
        return r -> {
            Thread t = new Thread(r, prefix + "-" + counter.incrementAndGet());
            t.setDaemon(true);
            return t;
        };
    }
}
