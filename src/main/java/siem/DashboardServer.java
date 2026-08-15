package siem;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.format.DateTimeFormatter;
import java.time.ZoneId;
import java.util.List;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Embedded HTTP server (built into the JDK - com.sun.net.httpserver, zero
 * external dependencies) that exposes the same live metrics as the console
 * Dashboard, but as JSON + a browser page that polls it.
 *
 * Two endpoints:
 *   GET /            -> static HTML/CSS/JS page (embedded as a string, no
 *                        separate resource files needed)
 *   GET /api/status  -> JSON snapshot of current metrics/state/alerts,
 *                        polled by the page's JS every 500ms
 *
 * This runs alongside the console Dashboard thread - both read the same
 * underlying thread-safe structures, neither blocks the ingestion pipeline.
 */
public class DashboardServer {

    private final HttpServer server;
    private final BlockingQueue<String> rawQueue;
    private final SlidingWindowStore windowStore;
    private final RulesEngine rulesEngine;
    private final AlertManager alertManager;
    private final AtomicLong generatedCount;
    private final AtomicLong processedCount;
    private final AtomicLong malformedCount;
    private final AtomicBoolean running;
    private final long startTime = System.currentTimeMillis();

    private volatile long lastProcessed = 0;
    private volatile long lastSampleTime = startTime;

    public DashboardServer(int port,
                            BlockingQueue<String> rawQueue,
                            SlidingWindowStore windowStore,
                            RulesEngine rulesEngine,
                            AlertManager alertManager,
                            AtomicLong generatedCount,
                            AtomicLong processedCount,
                            AtomicLong malformedCount,
                            AtomicBoolean running) throws IOException {
        this.rawQueue = rawQueue;
        this.windowStore = windowStore;
        this.rulesEngine = rulesEngine;
        this.alertManager = alertManager;
        this.generatedCount = generatedCount;
        this.processedCount = processedCount;
        this.malformedCount = malformedCount;
        this.running = running;

        this.server = HttpServer.create(new InetSocketAddress("localhost", port), 0);
        server.createContext("/", new PageHandler());
        server.createContext("/api/status", new StatusHandler());
        server.setExecutor(java.util.concurrent.Executors.newFixedThreadPool(2));
    }

    public void start() { server.start(); }
    public void stop() { server.stop(0); }

    // ---------------------------------------------------------------- JSON

    private String buildStatusJson() {
        long now = System.currentTimeMillis();
        long processedNow = processedCount.get();
        double intervalSec = Math.max(0.001, (now - lastSampleTime) / 1000.0);
        double throughput = (processedNow - lastProcessed) / intervalSec;
        lastProcessed = processedNow;
        lastSampleTime = now;

        Runtime rt = Runtime.getRuntime();
        long usedMb = (rt.totalMemory() - rt.freeMemory()) / (1024 * 1024);
        long maxMb = rt.maxMemory() / (1024 * 1024);
        long uptimeSec = (now - startTime) / 1000;

        StringBuilder json = new StringBuilder();
        json.append("{");
        json.append("\"running\":").append(running.get()).append(",");
        json.append("\"uptimeSec\":").append(uptimeSec).append(",");
        json.append("\"throughput\":").append(String.format("%.1f", throughput)).append(",");
        json.append("\"generated\":").append(generatedCount.get()).append(",");
        json.append("\"processed\":").append(processedCount.get()).append(",");
        json.append("\"malformed\":").append(malformedCount.get()).append(",");
        json.append("\"queueDepth\":").append(rawQueue.size()).append(",");
        json.append("\"eventsEvaluated\":").append(rulesEngine.getEventsEvaluated()).append(",");
        json.append("\"heapUsedMb\":").append(usedMb).append(",");
        json.append("\"heapMaxMb\":").append(maxMb).append(",");
        json.append("\"usersTracked\":").append(windowStore.totalTrackedUsers()).append(",");
        json.append("\"bufferedEvents\":").append(windowStore.totalBufferedEvents()).append(",");

        // per-user states
        json.append("\"states\":[");
        Map<String, RulesEngine.State> states = rulesEngine.snapshotStates();
        boolean first = true;
        for (Map.Entry<String, RulesEngine.State> e : states.entrySet()) {
            if (!first) json.append(",");
            first = false;
            json.append("{\"user\":\"").append(esc(e.getKey())).append("\",")
                .append("\"state\":\"").append(e.getValue()).append("\"}");
        }
        json.append("],");

        // alerts
        json.append("\"alerts\":[");
        List<Alert> alerts = alertManager.snapshot(20);
        DateTimeFormatter fmt = DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneId.systemDefault());
        first = true;
        for (Alert a : alerts) {
            if (!first) json.append(",");
            first = false;
            json.append("{")
                .append("\"time\":\"").append(fmt.format(a.getFiredAt())).append("\",")
                .append("\"severity\":\"").append(a.getSeverity()).append("\",")
                .append("\"user\":\"").append(esc(a.getUser())).append("\",")
                .append("\"message\":\"").append(esc(a.getMessage())).append("\"")
                .append("}");
        }
        json.append("],");
        json.append("\"totalAlerts\":").append(alertManager.totalFired());
        json.append("}");
        return json.toString();
    }

    private static String esc(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    // ------------------------------------------------------------ Handlers

    private class StatusHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            byte[] body = buildStatusJson().getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.getResponseHeaders().add("Access-Control-Allow-Origin", "*");
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(body);
            }
        }
    }

    private class PageHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            byte[] body = PAGE_HTML.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "text/html; charset=utf-8");
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(body);
            }
        }
    }

    // ------------------------------------------------------------- HTML/JS

    private static final String PAGE_HTML = """
        <!DOCTYPE html>
        <html lang="en">
        <head>
        <meta charset="UTF-8">
        <title>Concurrent SIEM Engine - Live Dashboard</title>
        <style>
          :root {
            --bg: #0b0f14; --panel: #111820; --border: #1f2a35;
            --text: #d7e0e8; --dim: #6b7a89; --green: #3ecf8e;
            --yellow: #e6c15c; --red: #e6605c; --cyan: #4fc3d9;
          }
          * { box-sizing: border-box; }
          body {
            background: var(--bg); color: var(--text);
            font-family: 'SF Mono', 'Consolas', 'Menlo', monospace;
            margin: 0; padding: 24px; font-size: 14px;
          }
          h1 {
            font-size: 18px; letter-spacing: 1px; color: var(--cyan);
            border-bottom: 1px solid var(--border); padding-bottom: 12px;
            margin-bottom: 20px;
          }
          .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin-bottom: 16px; }
          .panel {
            background: var(--panel); border: 1px solid var(--border);
            border-radius: 6px; padding: 16px;
          }
          .panel h2 {
            font-size: 12px; text-transform: uppercase; letter-spacing: 1px;
            color: var(--dim); margin: 0 0 12px 0;
          }
          .row { display: flex; justify-content: space-between; padding: 4px 0; }
          .row .label { color: var(--dim); }
          .row .value { font-weight: bold; }
          .value.green { color: var(--green); }
          .badge { padding: 2px 8px; border-radius: 10px; font-size: 11px; font-weight: bold; }
          .badge.idle { background: rgba(62,207,142,0.15); color: var(--green); }
          .badge.brute { background: rgba(230,193,92,0.15); color: var(--yellow); }
          .badge.compromised { background: rgba(230,96,92,0.2); color: var(--red); }
          .userlist { display: flex; flex-direction: column; gap: 6px; max-height: 220px; overflow-y: auto; }
          .userrow { display: flex; justify-content: space-between; align-items: center; }
          .alerts { max-height: 340px; overflow-y: auto; }
          .alert { padding: 8px 0; border-bottom: 1px solid var(--border); font-size: 13px; }
          .alert .meta { display: flex; gap: 8px; align-items: center; margin-bottom: 2px; }
          .sev { font-weight: bold; padding: 1px 6px; border-radius: 4px; font-size: 11px; }
          .sev.MEDIUM { background: rgba(230,193,92,0.2); color: var(--yellow); }
          .sev.CRITICAL { background: rgba(230,96,92,0.25); color: var(--red); }
          .time { color: var(--dim); }
          .user { color: var(--cyan); }
          .status-dot { width: 8px; height: 8px; border-radius: 50%; display: inline-block; margin-right: 6px; background: var(--green); }
        </style>
        </head>
        <body>
          <h1>&#9679; CONCURRENT SIEM ENGINE — LIVE THREAT DASHBOARD</h1>
          <div class="grid">
            <div class="panel">
              <h2>Pipeline</h2>
              <div class="row"><span class="label">Live throughput</span><span class="value green" id="throughput">-</span></div>
              <div class="row"><span class="label">Generated (total)</span><span class="value" id="generated">-</span></div>
              <div class="row"><span class="label">Processed (total)</span><span class="value" id="processed">-</span></div>
              <div class="row"><span class="label">Malformed dropped</span><span class="value" id="malformed">-</span></div>
              <div class="row"><span class="label">Raw queue depth</span><span class="value" id="queueDepth">-</span></div>
              <div class="row"><span class="label">Events evaluated (DFA)</span><span class="value" id="evaluated">-</span></div>
            </div>
            <div class="panel">
              <h2>Memory / Sliding Window</h2>
              <div class="row"><span class="label">Heap used / max</span><span class="value" id="heap">-</span></div>
              <div class="row"><span class="label">Users tracked</span><span class="value" id="usersTracked">-</span></div>
              <div class="row"><span class="label">Buffered events</span><span class="value" id="buffered">-</span></div>
              <div class="row"><span class="label">Uptime</span><span class="value" id="uptime">-</span></div>
              <div class="row"><span class="label"><span class="status-dot" id="statusDot"></span>Engine status</span><span class="value" id="status">-</span></div>
            </div>
          </div>
          <div class="grid">
            <div class="panel">
              <h2>User Threat States</h2>
              <div class="userlist" id="userlist"></div>
            </div>
            <div class="panel">
              <h2>Alert Feed <span style="color:var(--dim); font-weight:normal;" id="totalAlerts"></span></h2>
              <div class="alerts" id="alerts"></div>
            </div>
          </div>

        <script>
          function badgeClass(state) {
            if (state === 'IDLE') return 'idle';
            if (state === 'BRUTE_FORCE_CONFIRMED') return 'brute';
            return 'compromised';
          }
          function badgeLabel(state) {
            if (state === 'IDLE') return 'IDLE';
            if (state === 'BRUTE_FORCE_CONFIRMED') return 'BRUTE FORCE';
            return 'COMPROMISED';
          }
          async function poll() {
            try {
              const res = await fetch('/api/status');
              const d = await res.json();

              document.getElementById('throughput').textContent = d.throughput.toFixed(1) + ' ev/s';
              document.getElementById('generated').textContent = d.generated.toLocaleString();
              document.getElementById('processed').textContent = d.processed.toLocaleString();
              document.getElementById('malformed').textContent = d.malformed.toLocaleString();
              document.getElementById('queueDepth').textContent = d.queueDepth.toLocaleString();
              document.getElementById('evaluated').textContent = d.eventsEvaluated.toLocaleString();
              document.getElementById('heap').textContent = d.heapUsedMb + ' MB / ' + d.heapMaxMb + ' MB';
              document.getElementById('usersTracked').textContent = d.usersTracked;
              document.getElementById('buffered').textContent = d.bufferedEvents;
              document.getElementById('uptime').textContent = d.uptimeSec + 's';
              document.getElementById('status').textContent = d.running ? 'RUNNING' : 'STOPPED';
              document.getElementById('statusDot').style.background = d.running ? '#3ecf8e' : '#e6605c';
              document.getElementById('totalAlerts').textContent = '(total fired: ' + d.totalAlerts + ')';

              const userlist = document.getElementById('userlist');
              userlist.innerHTML = d.states.length ? '' : '<span style="color:var(--dim)">(no users observed yet)</span>';
              d.states.forEach(s => {
                const row = document.createElement('div');
                row.className = 'userrow';
                row.innerHTML = '<span>' + s.user + '</span><span class="badge ' + badgeClass(s.state) + '">' + badgeLabel(s.state) + '</span>';
                userlist.appendChild(row);
              });

              const alertsDiv = document.getElementById('alerts');
              alertsDiv.innerHTML = d.alerts.length ? '' : '<span style="color:var(--dim)">No alerts yet — monitoring...</span>';
              d.alerts.forEach(a => {
                const el = document.createElement('div');
                el.className = 'alert';
                el.innerHTML = '<div class="meta"><span class="time">' + a.time + '</span>' +
                  '<span class="sev ' + a.severity + '">' + a.severity + '</span>' +
                  '<span class="user">' + a.user + '</span></div>' +
                  '<div>' + a.message + '</div>';
                alertsDiv.appendChild(el);
              });
            } catch (e) {
              document.getElementById('status').textContent = 'DISCONNECTED';
            }
          }
          poll();
          setInterval(poll, 500);
        </script>
        </body>
        </html>
        """;
}
