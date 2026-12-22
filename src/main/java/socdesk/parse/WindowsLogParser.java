package socdesk.parse;

import socdesk.model.EventType;
import socdesk.model.LogEvent;

import java.time.DateTimeException;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/** Reads the CSV made by tools/export-windows-log.ps1. The first line names the columns. */
public class WindowsLogParser implements LogParser {
    private List<String> columns = List.of("time", "eventid", "user", "ip", "group");

    @Override
    public List<LogEvent> parse(String line) {
        if (!line.startsWith("\"")) {
            return List.of();
        }
        List<String> values = split(line);
        if (values.size() > 4 && values.get(0).equals("Time")) {
            columns = values.stream().map(name -> name.equals("Id") ? "eventid" : name.toLowerCase(Locale.ROOT)).toList();
            return List.of();
        }
        if (values.size() != columns.size()) {
            return List.of();
        }
        var row = new HashMap<String, String>();
        for (int i = 0; i < values.size(); i++) {
            if (!values.get(i).isEmpty() && !values.get(i).equals("-")) {
                row.put(columns.get(i), values.get(i));
            }
        }
        try {
            LocalDateTime time = LocalDateTime.parse(row.getOrDefault("time", ""));
            EventType type = type(row);
            return type == null ? List.of() : List.of(new LogEvent(time, "Windows", type,
                    row.getOrDefault("ip", ""), row.getOrDefault("user", ""), detail(type, row), 0, row));
        } catch (DateTimeException e) {
            return List.of();
        }
    }

    private static EventType type(Map<String, String> row) {
        return switch (row.getOrDefault("eventid", "")) {
            case "4624" -> EventType.LOGIN_OK;
            case "4625" -> EventType.LOGIN_FAILED;
            case "1", "4688" -> row.containsKey("image") ? EventType.COMMAND : null; // Sysmon, and Windows itself
            case "4697", "7045" -> EventType.SERVICE_ADDED;
            case "4698" -> EventType.TASK_ADDED;
            case "4720" -> EventType.ACCOUNT_CREATED;
            case "4728", "4732", "4756" ->
                    row.getOrDefault("group", "").toLowerCase(Locale.ROOT).contains("admin") ? EventType.ADMIN_ADDED : null;
            case "4740" -> EventType.ACCOUNT_LOCKED;
            case "1102" -> EventType.LOG_CLEARED;
            default -> null;
        };
    }

    private static String detail(EventType type, Map<String, String> row) {
        return switch (type) {
            case COMMAND -> row.getOrDefault("commandline", row.get("image"));
            case SERVICE_ADDED -> row.getOrDefault("servicename", "unnamed") + ": " + row.getOrDefault("imagepath", "");
            case TASK_ADDED -> row.getOrDefault("taskname", "unnamed") + " " + row.getOrDefault("taskcontent", "");
            default -> "Event ID " + row.get("eventid") + (row.containsKey("group") ? ", group: " + row.get("group") : "");
        };
    }

    /** Splits a CSV line where every value has quotes. A quote inside a value is written twice. */
    private static List<String> split(String line) {
        var values = new ArrayList<String>();
        var value = new StringBuilder();
        boolean inside = false;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (c == '"' && inside && i + 1 < line.length() && line.charAt(i + 1) == '"') {
                value.append('"');
                i++;
            } else if (c == '"') {
                inside = !inside;
            } else if (c == ',' && !inside) {
                values.add(value.toString());
                value.setLength(0);
            } else {
                value.append(c);
            }
        }
        values.add(value.toString());
        return values;
    }
}
