package socdesk;

import org.junit.jupiter.api.Test;
import socdesk.detect.DetectionEngine;
import socdesk.model.Alert;
import socdesk.model.EventType;
import socdesk.model.LogEvent;
import socdesk.model.Settings;
import socdesk.model.Severity;
import socdesk.parse.LogReader;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static socdesk.TestEvents.failures;
import static socdesk.TestEvents.login;
import static socdesk.TestEvents.web;
import static socdesk.TestEvents.windows;

class DetectionTest {
    private static final String BAD = "203.0.113.9";

    static List<Alert> alerts(List<LogEvent> events) {
        return new DetectionEngine().analyse(events, Settings.STANDARD);
    }

    static List<String> rules(List<LogEvent> events) {
        return alerts(events).stream().map(Alert::rule).toList();
    }

    @Test
    void bruteForceNeedsEnoughFailuresCloseTogether() {
        assertEquals(List.of("Brute force"), rules(failures(5, BAD, "root", 10)));
        assertEquals(List.of(), rules(failures(4, BAD, "root", 10)));
        assertEquals(List.of(), rules(failures(20, BAD, "root", 120)));
    }

    @Test
    void oneLongAttackIsOneAlertWithAllTheEvidence() {
        List<Alert> found = alerts(failures(500, BAD, "root", 10));
        assertEquals(1, found.size());
        assertEquals(500, found.get(0).evidence().size());
    }

    @Test
    void gettingInAfterGuessingIsCritical() {
        var events = new ArrayList<>(failures(6, BAD, "root", 10));
        events.add(login(true, BAD, "root", 90));
        assertEquals(Severity.CRITICAL, alerts(events).get(0).severity());

        events.set(6, login(true, BAD, "root", 7200));
        assertEquals(List.of("Brute force"), rules(events));
        events.set(6, login(true, "10.0.0.1", "root", 90));
        assertEquals(List.of("Brute force"), rules(events));
    }

    @Test
    void sprayingIsToldApartFromBruteForce() {
        var events = new ArrayList<LogEvent>();
        for (int i = 0; i < 8; i++) {
            events.add(login(false, BAD, "user" + i, i * 20));
        }
        assertEquals(List.of("Password spraying"), rules(events));
    }

    @Test
    void manyAddressesAgainstOneAccount() {
        var events = new ArrayList<LogEvent>();
        for (int i = 0; i < 8; i++) {
            events.add(login(false, "192.0.2." + i, "finance", i * 20));
        }
        assertEquals(List.of("Attack from many addresses"), rules(events));
    }

    @Test
    void webAttacksAreFoundEvenWhenHidden() {
        assertEquals(List.of("SQL injection"), rules(List.of(web("/p?id=1%27+OR+%271%27%3D%271", 200, 0))));
        assertEquals(List.of("SQL injection"), rules(List.of(web("/p?id=1%2527%2520OR%25201%253D1", 200, 0))));
        assertEquals(List.of("SQL injection"), rules(List.of(web("/p?id=1/**/union/**/select/**/1&x=%", 200, 0))));
        assertEquals(List.of("Cross-site scripting"), rules(List.of(web("/s?q=%3Cscript%3Ealert(1)", 200, 0))));
        assertEquals(List.of("Path traversal"), rules(List.of(web("/f?n=..%2F..%2F..%2Fetc%2Fpasswd", 403, 0))));
        assertEquals(List.of("Command injection"), rules(List.of(web("/r?c=x;whoami", 200, 0))));
    }

    @Test
    void ordinaryRequestsRaiseNothing() {
        for (String address : List.of("/", "/search?q=student+union", "/search?q=O%27Brien", "/search?q=select+a+gift",
                "/search?q=salt+and+vinegar", "/a/../b", "/cat?id=1&dog=2", "/100%+off", "/online=yes")) {
            assertEquals(List.of(), rules(List.of(web(address, 200, 0))), address);
        }
    }

    @Test
    void scanningNeedsManyMissingPages() {
        var events = new ArrayList<LogEvent>();
        for (int i = 0; i < 20; i++) {
            events.add(web("/page" + i, 404, i));
        }
        assertEquals(List.of("Website scanning"), rules(events));
        assertEquals(List.of(), rules(events.subList(0, 19)));
    }

    @Test
    void windowsChanges() {
        assertEquals(List.of("Security log cleared", "New administrator", "New account"), rules(List.of(
                windows(EventType.ACCOUNT_CREATED, "a"), windows(EventType.ADMIN_ADDED, "a"), windows(EventType.LOG_CLEARED, "a"))));
    }

    @Test
    void ignoredSourcesAndNewLimitsAreRespected() {
        List<LogEvent> events = failures(5, BAD, "root", 10);
        assertTrue(new DetectionEngine().analyse(events, Settings.STANDARD.ignoring(BAD)).isEmpty());
        assertTrue(new DetectionEngine().analyse(events, new Settings(6, 5, 20, java.util.Set.of())).isEmpty());
    }

    @Test
    void alertsKeepTheSameIdAsTheyGrow() {
        assertEquals(alerts(failures(5, BAD, "root", 10)).get(0).id(), alerts(failures(50, BAD, "root", 10)).get(0).id());
    }

    @Test
    void theDemoShowsEveryKindOfAlert() throws IOException {
        var events = new ArrayList<LogEvent>();
        for (String name : List.of("auth.log", "access.log", "windows.csv")) {
            events.addAll(new LogReader().readAll(DetectionTest.class.getResourceAsStream("/demo/" + name)));
        }
        assertEquals(List.of("Attack from many addresses", "Brute force", "Brute force", "Cross-site scripting",
                "Login after password guessing", "New account", "New account", "New administrator", "Password spraying",
                "Path traversal", "SQL injection", "Security log cleared", "Website scanning"),
                rules(events).stream().sorted().toList());
    }
}
