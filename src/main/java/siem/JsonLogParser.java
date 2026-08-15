package siem;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Minimal, dependency-free JSON parser tailored to the flat log schema
 * produced by LogGenerator: {"ts":..,"type":"..","user":"..","src_ip":"..","detail":".."}
 *
 * In a production system you'd use Jackson/Gson; this hand-rolled version
 * exists so the whole project compiles with zero external dependencies
 * and still demonstrates a genuine parse -> validate -> construct pipeline stage.
 */
public final class JsonLogParser {

    private static final Pattern FIELD =
            Pattern.compile("\"(ts|type|user|src_ip|detail)\":\\s*(\"([^\"]*)\"|(\\d+))");

    private JsonLogParser() {}

    public static LogEvent parse(String rawJson) {
        long ts = 0L;
        String type = null, user = null, ip = null, detail = null;

        Matcher m = FIELD.matcher(rawJson);
        while (m.find()) {
            String key = m.group(1);
            String strVal = m.group(3);
            String numVal = m.group(4);
            switch (key) {
                case "ts" -> ts = Long.parseLong(numVal);
                case "type" -> type = strVal;
                case "user" -> user = strVal;
                case "src_ip" -> ip = strVal;
                case "detail" -> detail = strVal;
                default -> { /* ignore unknown fields */ }
            }
        }

        if (type == null || user == null || ip == null) {
            throw new IllegalArgumentException("Malformed log line, missing required field: " + rawJson);
        }

        LogEvent.Type parsedType = LogEvent.Type.valueOf(type);
        return new LogEvent(ts, parsedType, user, ip, detail == null ? "" : detail);
    }
}
