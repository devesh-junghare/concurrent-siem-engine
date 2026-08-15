# High-Performance Concurrent Event-Driven SIEM Core

A lightweight, in-memory Security Information and Event Management (SIEM)
engine written in pure Java (no external dependencies). It ingests mock
system/network logs concurrently, buffers them in a per-user sliding time
window, and uses a hand-built deterministic finite automaton (DFA) to detect
a real multi-stage attack pattern — brute-force login followed by lateral
movement — in real time. Results are rendered to a live ANSI-colored console
dashboard.

## Architecture

```
LogGenerator (producer thread)
     │  raw JSON log lines
     ▼
BlockingQueue<String>                 <- bounded hand-off, natural backpressure
     │
     ▼
IngestionPipeline (ExecutorService thread pool, N workers)
     │  JsonLogParser: raw JSON -> LogEvent
     ├──► SlidingWindowStore   per-user, time-bounded event history
     └──► RulesEngine (DFA)    per-user attack-pattern state machine
                │
                ▼
          AlertManager          lock-free alert sink (ConcurrentLinkedDeque)
                │
                ▼
          Dashboard thread      live ANSI console render loop (500ms tick)
```

### Detection logic (the DFA)

Each user has exactly one state at any time:

| State | Meaning |
|---|---|
| `IDLE` | Nothing suspicious recently |
| `BRUTE_FORCE_CONFIRMED` | ≥5 `AUTH_FAILURE` events from one IP within a 10s window |
| `COMPROMISED` | A `FILE_DOWNLOAD` arrived from a **different** IP within 30s of brute-force confirmation — classic "credentials cracked, stolen session used elsewhere" lateral-movement signature |

Transitions are deterministic and evaluated inside a `synchronized` block
scoped to a **per-user** state object, so threads handling different users
never contend with each other — only concurrent events for the *same* user
serialize, which is exactly the correctness guarantee a shared state machine
needs under concurrent load.

## Concurrency techniques demonstrated

- **Producer/consumer pipeline** via `BlockingQueue` decoupling log
  generation from parsing/processing.
- **Fixed-size worker pool** (`ExecutorService` + custom `ThreadFactory`)
  processing the queue in parallel.
- **Fine-grained locking**: per-user locks instead of one global lock, so
  the detection engine scales with the number of distinct users, not total
  event volume.
- **Lock-free structures**: `ConcurrentHashMap`, `ConcurrentLinkedDeque`,
  and `AtomicLong` for metrics/state that many threads touch without
  blocking each other.
- **Bounded, self-evicting sliding window** so memory stays flat no matter
  how long the engine runs.
- **Graceful shutdown**: a shutdown hook and an `AtomicBoolean` running flag
  let the queue drain and workers exit cleanly instead of being killed
  mid-processing.

## Running it

Requires JDK 17+ (uses records-free but modern switch expressions — works
on JDK 17 and above; developed/tested on JDK 21).

```bash
cd siem-core
javac -d out src/main/java/siem/*.java
java -cp out siem.Main [durationSeconds] [workerThreads]

# example: run for 60 seconds with 8 ingestion workers
java -cp out siem.Main 60 8
```

The dashboard repaints in place every 500ms showing live throughput
(events/sec), queue depth, heap usage, per-user threat states, and a
rolling alert feed. ~6% of generated traffic is scripted into a realistic
attack burst so you'll see `MEDIUM` and `CRITICAL` alerts fire within the
first 10–15 seconds of any run.

## Project structure

```
src/main/java/siem/
  LogEvent.java          domain object for a parsed log entry
  LogGenerator.java       producer: generates mock JSON logs + attack bursts
  JsonLogParser.java      dependency-free JSON parsing
  IngestionPipeline.java  thread-pool workers: parse -> store -> evaluate
  SlidingWindowStore.java per-user, time-bounded in-memory event buffer
  RulesEngine.java        the DFA / attack-pattern detector
  Alert.java, AlertManager.java   alert model + lock-free alert sink
  Dashboard.java           ANSI console live-rendering thread
  Main.java                wiring + lifecycle
```

## Resume bullets

- Designed and built a **multithreaded SIEM engine in Java** implementing a
  producer-consumer pipeline (`BlockingQueue` + `ExecutorService`) capable of
  ingesting and parsing security logs concurrently across a configurable
  worker pool.
- Implemented a **custom deterministic finite automaton** for real-time
  multi-stage attack detection (brute-force → lateral movement), using
  fine-grained per-entity locking to keep detection latency low under
  concurrent load.
- Built a **bounded, self-evicting sliding-window** in-memory store
  (`ConcurrentHashMap` + `ConcurrentLinkedDeque`) to keep memory usage flat
  under continuous high-throughput log ingestion.
- Built a **live ANSI console dashboard** surfacing throughput, heap usage,
  and per-entity threat state without pausing the underlying pipeline.

## Interview talking points to prepare

1. **Why BlockingQueue instead of a plain List + lock?** Backpressure:
   producers block/park cheaply instead of busy-waiting or growing memory
   unbounded if consumers fall behind.
2. **Why per-user locks instead of one global lock on the RulesEngine?**
   Throughput — contention is limited to events about the *same* user, so
   the engine scales roughly linearly with distinct entities rather than
   total event volume.
3. **Why is the DFA "deterministic"?** For any (state, event) pair there is
   exactly one resulting state — no ambiguity, which is what makes it
   auditable and easy to reason about/unit test compared to ad-hoc if/else
   heuristics scattered through the codebase.
4. **What would you change for a real production SIEM?** Persist events to
   a durable log (Kafka), replace the in-memory sliding window with a
   time-series store, externalize the JSON parsing to a battle-tested
   library, and add rule configuration (YAML/DSL) instead of hardcoded
   thresholds.
5. **How would you test the concurrency correctness?** Use
   `ExecutorService`-driven concurrent stress tests hammering the same user
   from multiple threads and asserting no lost/duplicated state
   transitions; consider `jcstress` for rigorous memory-model-level testing.
