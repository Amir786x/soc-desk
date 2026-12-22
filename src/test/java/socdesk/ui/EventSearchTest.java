package socdesk.ui;

import org.junit.jupiter.api.Test;
import socdesk.model.EventType;
import socdesk.model.LogEvent;

import java.time.LocalDateTime;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class EventSearchTest {
    private static final LogEvent EVENT = new LogEvent(LocalDateTime.of(2026, 12, 21, 12, 0), "SSH",
            EventType.LOGIN_FAILED, "203.0.113.9", "root", "Method: password", 0);

    @Test
    void wordsFieldsAndMinusWork() {
        for (String text : new String[]{"", "ROOT", "root failed", "user:root ip:203", "-sam", "type:failed -user:sam", "12:00"}) {
            assertTrue(EventSearch.parse(text).test(EVENT), text);
        }
        for (String text : new String[]{"sam", "root sam", "user:203", "-root", "ip:113"}) {
            assertFalse(EventSearch.parse(text).test(EVENT), text);
        }
    }
}
