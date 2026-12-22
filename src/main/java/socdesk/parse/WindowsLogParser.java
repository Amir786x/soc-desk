package socdesk.parse;

import socdesk.model.EventType;
import socdesk.model.LogEvent;

import java.time.DateTimeException;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Reads the CSV made by tools/export-windows-log.ps1 from the Windows Security log. */
public class WindowsLogParser implements LogParser {
    // "2026-12-21T09:14:02","4625","sam","10.0.0.9",""   (time, event ID, user, address, group)
    private static final Pattern LINE = Pattern.compile(
            "\"(\\d{4}-\\d\\d-\\d\\dT[\\d:.]+)\",\"(\\d+)\",\"([^\"]*)\",\"([^\"]*)\",\"([^\"]*)\"");

    @Override
    public List<LogEvent> parse(String line) {
        Matcher parts = LINE.matcher(line);
        if (!parts.matches()) {
            return List.of();
        }
        String group = parts.group(5);
        EventType type = switch (parts.group(2)) {
            case "4624" -> EventType.LOGIN_OK;
            case "4625" -> EventType.LOGIN_FAILED;
            case "4720" -> EventType.ACCOUNT_CREATED;
            case "4728", "4732", "4756" ->
                    group.toLowerCase(Locale.ROOT).contains("admin") ? EventType.ADMIN_ADDED : null;
            case "1102" -> EventType.LOG_CLEARED;
            default -> null;
        };
        if (type == null) {
            return List.of();
        }
        try {
            String ip = parts.group(4).equals("-") ? "" : parts.group(4);
            String detail = "Event ID " + parts.group(2) + (group.isEmpty() ? "" : ", group: " + group);
            return List.of(new LogEvent(LocalDateTime.parse(parts.group(1)), "Windows", type,
                    ip, parts.group(3), detail, 0));
        } catch (DateTimeException e) {
            return List.of();
        }
    }
}
