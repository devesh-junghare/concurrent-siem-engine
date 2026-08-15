package siem;

import java.util.List;
import java.util.Random;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Producer thread. Simulates a live stream of raw JSON system/network logs
 * arriving from many hosts and pushes the raw strings onto a BlockingQueue
 * for the ingestion pipeline to consume.
 *
 * A small percentage of the traffic is deliberately shaped into a realistic
 * "brute-force -> lateral movement" attack pattern so the Rules Engine has
 * something real to detect, alongside pure background noise.
 */
public class LogGenerator implements Runnable {

    private final BlockingQueue<String> rawQueue;
    private final AtomicBoolean running;
    private final AtomicLong generatedCount;
    private final Random random = new Random();

    private static final List<String> USERS = List.of(
            "alice", "bob", "carol", "dave", "svc-backup", "eve", "frank"
    );
    private static final List<String> IPS = List.of(
            "10.0.0.12", "10.0.0.45", "10.0.1.9", "192.168.1.23",
            "192.168.1.77", "172.16.5.5", "203.0.113.8", "198.51.100.14"
    );
    private static final List<String> FILES = List.of(
            "/etc/passwd", "payroll_q3.xlsx", "customer_db_dump.sql",
            "id_rsa", "finance_report.pdf", "hr_records.csv"
    );

    public LogGenerator(BlockingQueue<String> rawQueue, AtomicBoolean running, AtomicLong generatedCount) {
        this.rawQueue = rawQueue;
        this.running = running;
        this.generatedCount = generatedCount;
    }

    @Override
    public void run() {
        try {
            while (running.get()) {
                // ~6% chance to fire a scripted attack burst (brute force -> lateral movement)
                if (random.nextInt(100) < 6) {
                    emitAttackBurst();
                } else {
                    emitBackgroundNoise();
                }
                // Randomized micro-sleep gives a realistic, bursty arrival rate (high throughput)
                Thread.sleep(5 + random.nextInt(15));
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private void emitBackgroundNoise() throws InterruptedException {
        String user = pick(USERS);
        String ip = pick(IPS);
        LogEvent.Type type = LogEvent.Type.values()[random.nextInt(LogEvent.Type.values().length)];
        put(toJson(type, user, ip, randomDetail(type)));
    }

    /**
     * Scripts a realistic multi-stage attack: 5+ AUTH_FAILURE events for one
     * user within a few seconds (brute force), followed shortly after by a
     * FILE_DOWNLOAD from a DIFFERENT ip (lateral movement / stolen session).
     */
    private void emitAttackBurst() throws InterruptedException {
        String victim = pick(USERS);
        String attackerIp = pick(IPS);
        String differentIp;
        do {
            differentIp = pick(IPS);
        } while (differentIp.equals(attackerIp));

        int failures = 5 + random.nextInt(3); // 5-7 failures
        for (int i = 0; i < failures; i++) {
            put(toJson(LogEvent.Type.AUTH_FAILURE, victim, attackerIp, "invalid_password_attempt_" + i));
            Thread.sleep(random.nextInt(400)); // stay well within a 10s window
        }
        Thread.sleep(200 + random.nextInt(800));
        put(toJson(LogEvent.Type.FILE_DOWNLOAD, victim, differentIp, pick(FILES)));
        generatedCount.addAndGet(failures + 1L);
    }

    private void put(String json) throws InterruptedException {
        rawQueue.put(json);
        generatedCount.incrementAndGet();
    }

    private String randomDetail(LogEvent.Type type) {
        return switch (type) {
            case AUTH_FAILURE -> "invalid_password";
            case AUTH_SUCCESS -> "session_established";
            case FILE_ACCESS -> pick(FILES);
            case FILE_DOWNLOAD -> pick(FILES);
            case NETWORK_CONNECTION -> "port_" + (1000 + random.nextInt(64000));
            case PORT_SCAN -> "scan_range_1-1024";
        };
    }

    private String pick(List<String> list) {
        return list.get(random.nextInt(list.size()));
    }

    /** Hand-rolled JSON encoding to keep this dependency-free (no external JSON lib). */
    private String toJson(LogEvent.Type type, String user, String ip, String detail) {
        return "{\"ts\":" + System.currentTimeMillis() +
                ",\"type\":\"" + type + "\"" +
                ",\"user\":\"" + user + "\"" +
                ",\"src_ip\":\"" + ip + "\"" +
                ",\"detail\":\"" + detail + "\"}";
    }
}
