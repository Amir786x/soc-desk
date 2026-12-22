package socdesk.detect;

import socdesk.model.LogEvent;

import java.time.Duration;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.function.Predicate;

/** Shared helpers for finding many events close together. */
public final class Bursts {
    private Bursts() {
    }

    /** Sorts events into groups, such as one group for each address. */
    public static Map<String, List<LogEvent>> group(List<LogEvent> events, Predicate<LogEvent> wanted,
                                             Function<LogEvent, String> key) {
        var groups = new LinkedHashMap<String, List<LogEvent>>();
        for (LogEvent event : events) {
            if (wanted.test(event) && !key.apply(event).isEmpty()) {
                groups.computeIfAbsent(key.apply(event), k -> new ArrayList<>()).add(event);
            }
        }
        return groups;
    }

    /**
     * Finds each run of events. A run starts when enough happen inside the time window,
     * and carries on until there is a gap longer than the window.
     */
    public static List<List<LogEvent>> find(List<LogEvent> events, int enough, Duration window) {
        var bursts = new ArrayList<List<LogEvent>>();
        var recent = new ArrayDeque<LogEvent>();
        List<LogEvent> current = null;
        for (LogEvent event : events) {
            if (current != null && within(current.get(current.size() - 1), event, window)) {
                current.add(event);
                continue;
            }
            current = null;
            while (!recent.isEmpty() && !within(recent.peekFirst(), event, window)) {
                recent.removeFirst();
            }
            recent.addLast(event);
            if (recent.size() >= enough) {
                current = new ArrayList<>(recent);
                bursts.add(current);
                recent.clear();
            }
        }
        return bursts;
    }

    private static boolean within(LogEvent earlier, LogEvent later, Duration window) {
        return Duration.between(earlier.time(), later.time()).compareTo(window) <= 0;
    }
}
