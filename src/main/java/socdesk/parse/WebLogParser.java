package socdesk.parse;

import socdesk.model.EventType;
import socdesk.model.LogEvent;

import java.time.DateTimeException;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Reads the access logs written by Apache and Nginx. */
public class WebLogParser implements LogParser {
    // 10.0.0.5 - - [21/Dec/2026:11:02:14 +0000] "GET /shop?id=1 HTTP/1.1" 200 512 "referer" "browser"
    private static final String QUOTED = "\"((?:[^\"\\\\]|\\\\.)*+)\"";
    private static final Pattern LINE = Pattern.compile(
            "(\\S+) \\S+ (\\S+) \\[(\\d\\d/\\w{3}/\\d{4}:\\d\\d:\\d\\d:\\d\\d [+-]\\d{4})] "
                    + "\"([A-Z]+) ((?:[^\"\\\\]|\\\\.)*+)\" (\\d{3})\\b(?: \\S+ " + QUOTED + " " + QUOTED + ")?.*");
    private static final DateTimeFormatter TIME =
            DateTimeFormatter.ofPattern("dd/MMM/yyyy:HH:mm:ss Z", Locale.ENGLISH);
    private final ZoneId zone;

    public WebLogParser(ZoneId zone) {
        this.zone = zone;
    }

    @Override
    public List<LogEvent> parse(String line) {
        Matcher parts = LINE.matcher(line);
        if (!parts.matches()) {
            return List.of();
        }
        String method = parts.group(4);
        String address = parts.group(5).replaceFirst(" HTTP/[\\d.]+$", "");
        var fields = new HashMap<String, String>();
        fields.put("cs-method", method);
        fields.put("cs-uri-query", address); // most Sigma web rules expect the whole address here
        fields.put("cs-uri-stem", address.split("\\?", 2)[0]);
        if (parts.group(7) != null) {
            fields.put("cs-referer", parts.group(7));
            fields.put("cs-user-agent", parts.group(8));
        }
        try {
            String user = parts.group(2).equals("-") ? "" : parts.group(2);
            return List.of(new LogEvent(
                    OffsetDateTime.parse(parts.group(3), TIME).atZoneSameInstant(zone).toLocalDateTime(), "Web",
                    EventType.WEB_REQUEST, parts.group(1), user, method + " " + address,
                    Integer.parseInt(parts.group(6)), fields));
        } catch (DateTimeException e) {
            return List.of();
        }
    }
}
