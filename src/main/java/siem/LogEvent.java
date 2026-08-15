package siem;

import java.time.Instant;

/**
 * Immutable representation of a single parsed security log event.
 * This is the "domain object" produced by the Ingestion Pipeline after
 * parsing raw JSON coming off the wire.
 */
public final class LogEvent {

    public enum Type {
        AUTH_FAILURE,
        AUTH_SUCCESS,
        FILE_ACCESS,
        FILE_DOWNLOAD,
        NETWORK_CONNECTION,
        PORT_SCAN
    }

    private final long timestampMillis;
    private final Type type;
    private final String user;
    private final String sourceIp;
    private final String detail;

    public LogEvent(long timestampMillis, Type type, String user, String sourceIp, String detail) {
        this.timestampMillis = timestampMillis;
        this.type = type;
        this.user = user;
        this.sourceIp = sourceIp;
        this.detail = detail;
    }

    public long getTimestampMillis() { return timestampMillis; }
    public Type getType() { return type; }
    public String getUser() { return user; }
    public String getSourceIp() { return sourceIp; }
    public String getDetail() { return detail; }

    @Override
    public String toString() {
        return "[" + Instant.ofEpochMilli(timestampMillis) + "] " + type +
                " user=" + user + " ip=" + sourceIp + " detail=" + detail;
    }
}
