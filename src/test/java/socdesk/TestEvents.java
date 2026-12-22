package socdesk;

import socdesk.model.EventType;
import socdesk.model.LogEvent;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

/** Makes events for the tests. */
final class TestEvents {
    static final LocalDateTime NOON = LocalDateTime.of(2026, 12, 21, 12, 0);

    private TestEvents() {
    }

    static LogEvent login(boolean ok, String ip, String user, int second) {
        return new LogEvent(NOON.plusSeconds(second), "SSH",
                ok ? EventType.LOGIN_OK : EventType.LOGIN_FAILED, ip, user, "", 0);
    }

    static List<LogEvent> failures(int count, String ip, String user, int gap) {
        var events = new ArrayList<LogEvent>();
        for (int i = 0; i < count; i++) {
            events.add(login(false, ip, user, i * gap));
        }
        return events;
    }

    static LogEvent web(String address, int status, int second) {
        return new LogEvent(NOON.plusSeconds(second), "Web", EventType.WEB_REQUEST, "192.0.2.7", "", "GET " + address, status);
    }

    static LogEvent windows(EventType type, String user) {
        return new LogEvent(NOON, "Windows", type, "", user, "", 0);
    }
}
