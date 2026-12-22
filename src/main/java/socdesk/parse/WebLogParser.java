package socdesk.parse;

import socdesk.model.EventType;
import socdesk.model.LogEvent;

import java.time.DateTimeException;
import java.time.OffsetDateTime;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Reads the access logs written by Apache and Nginx. */
public class WebLogParser implements LogParser {
    // 10.0.0.5 - - [21/Dec/2026:11:02:14 +0000] "GET /shop?id=1 HTTP/1.1" 200 512
    private static final Pattern LINE = Pattern.compile(
            "(\\S+) \\S+ (\\S+) \\[(\\d\\d/\\w{3}/\\d{4}:\\d\\d:\\d\\d:\\d\\d [+-]\\d{4})] "
                    + "\"([A-Z]+) ((?:[^\"\\\\]|\\\\.)*+)\" (\\d{3})\\b.*");
    private static final DateTimeFormatter TIME =
            DateTimeFormatter.ofPattern("dd/MMM/yyyy:HH:mm:ss Z", Locale.ENGLISH);

    @Override
    public List<LogEvent> parse(String line) {
        Matcher parts = LINE.matcher(line);
        if (!parts.matches()) {
            return List.of();
        }
        try {
            String address = parts.group(5).replaceFirst(" HTTP/[\\d.]+$", "");
            String user = parts.group(2).equals("-") ? "" : parts.group(2);
            return List.of(new LogEvent(OffsetDateTime.parse(parts.group(3), TIME).toLocalDateTime(), "Web",
                    EventType.WEB_REQUEST, parts.group(1), user, parts.group(4) + " " + address,
                    Integer.parseInt(parts.group(6))));
        } catch (DateTimeException e) {
            return List.of();
        }
    }
}
