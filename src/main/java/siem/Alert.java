package siem;

import java.time.Instant;

public final class Alert {

    public enum Severity { LOW, MEDIUM, HIGH, CRITICAL }

    private final Instant firedAt;
    private final Severity severity;
    private final String user;
    private final String message;

    public Alert(Severity severity, String user, String message) {
        this.firedAt = Instant.now();
        this.severity = severity;
        this.user = user;
        this.message = message;
    }

    public Instant getFiredAt() { return firedAt; }
    public Severity getSeverity() { return severity; }
    public String getUser() { return user; }
    public String getMessage() { return message; }
}
