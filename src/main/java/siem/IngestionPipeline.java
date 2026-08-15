package siem;

import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * The Ingestion Pipeline: a fixed-size worker pool (ExecutorService) pulling
 * raw JSON strings off a BlockingQueue, parsing them, and fanning the parsed
 * LogEvent out to (a) the sliding-window store and (b) the rules engine.
 *
 * Using a BlockingQueue as the hand-off point decouples the producer
 * (LogGenerator) from the consumers (parser workers) so a slow burst of
 * processing never blocks log generation beyond the queue's capacity, and
 * workers block cheaply (no busy-waiting) when there's nothing to do.
 */
public class IngestionPipeline {

    private final BlockingQueue<String> rawQueue;
    private final ExecutorService workerPool;
    private final SlidingWindowStore windowStore;
    private final RulesEngine rulesEngine;
    private final AtomicBoolean running;
    private final AtomicLong processedCount;
    private final AtomicLong malformedCount;
    private final int workerCount;

    public IngestionPipeline(BlockingQueue<String> rawQueue,
                              ExecutorService workerPool,
                              int workerCount,
                              SlidingWindowStore windowStore,
                              RulesEngine rulesEngine,
                              AtomicBoolean running,
                              AtomicLong processedCount,
                              AtomicLong malformedCount) {
        this.rawQueue = rawQueue;
        this.workerPool = workerPool;
        this.workerCount = workerCount;
        this.windowStore = windowStore;
        this.rulesEngine = rulesEngine;
        this.running = running;
        this.processedCount = processedCount;
        this.malformedCount = malformedCount;
    }

    /** Submits `workerCount` long-running worker loops to the thread pool. */
    public void start() {
        for (int i = 0; i < workerCount; i++) {
            workerPool.submit(this::workerLoop);
        }
    }

    private void workerLoop() {
        while (running.get() || !rawQueue.isEmpty()) {
            try {
                String raw = rawQueue.poll(200, java.util.concurrent.TimeUnit.MILLISECONDS);
                if (raw == null) continue; // no work available, loop back and check `running`

                try {
                    LogEvent event = JsonLogParser.parse(raw);
                    windowStore.add(event);
                    rulesEngine.evaluate(event);
                    processedCount.incrementAndGet();
                } catch (IllegalArgumentException malformed) {
                    malformedCount.incrementAndGet();
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
        }
    }
}
