package socdesk;

import org.junit.jupiter.api.Test;
import socdesk.detect.DetectionEngine;
import socdesk.detect.IncidentBuilder;
import socdesk.model.EventType;
import socdesk.model.Incident;
import socdesk.model.LogEvent;
import socdesk.model.Settings;
import socdesk.model.Severity;
import socdesk.model.Tactic;
import socdesk.parse.LogReader;
import socdesk.sigma.RuleBook;

import java.io.IOException;
import java.nio.file.Path;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static socdesk.TestEvents.NOON;
import static socdesk.TestEvents.failures;
import static socdesk.TestEvents.login;
import static socdesk.TestEvents.web;

class IncidentTest {
    private static final String BAD = "203.0.113.9";

    static List<Incident> incidents(List<LogEvent> events) {
        return IncidentBuilder.build(new DetectionEngine(List.of()).analyse(events, Settings.STANDARD));
    }

    static LogEvent change(EventType type, String user, String actor, int hours) {
        return new LogEvent(NOON.plusHours(hours), "Windows", type, "", user, "", 0, Map.of("subjectusername", actor));
    }

    @Test
    void theAttackerIsFollowedFromTheirAddressToTheAccountTheyTookAndTheOneTheyMade() {
        var events = new ArrayList<>(failures(6, BAD, "backup", 10));
        events.add(login(true, BAD, "backup", 90));
        events.add(change(EventType.ACCOUNT_CREATED, "helper", "backup", 1));
        events.add(change(EventType.LOG_CLEARED, "helper", "helper", 2));
        List<Incident> found = incidents(events);
        assertEquals(1, found.size());
        assertEquals("Account taken over: backup", found.get(0).title());
        assertEquals(Severity.CRITICAL, found.get(0).severity());
        assertEquals(Set.of("backup", "helper"), found.get(0).accounts());
        assertEquals(Set.of(Tactic.INITIAL_ACCESS, Tactic.PERSISTENCE, Tactic.DEFENSE_EVASION, Tactic.CREDENTIAL_ACCESS),
                found.get(0).stages());
    }

    @Test
    void attackersGuessingTheSameAccountAreNotJoined() {
        var events = new ArrayList<>(failures(6, BAD, "admin", 10));
        events.addAll(failures(6, "192.0.2.50", "admin", 10));
        assertEquals(2, incidents(events).size());
    }

    @Test
    void sharedAccountsAndLongGapsDoNotJoinIncidents() {
        assertEquals(2, incidents(List.of(change(EventType.ACCOUNT_CREATED, "a", "SYSTEM", 0),
                change(EventType.ACCOUNT_CREATED, "b", "SYSTEM", 1))).size());
        assertEquals(1, incidents(List.of(change(EventType.ACCOUNT_CREATED, "a", "eve", 0),
                change(EventType.ACCOUNT_CREATED, "b", "eve", 12))).size());
        assertEquals(2, incidents(List.of(change(EventType.ACCOUNT_CREATED, "a", "eve", 0),
                change(EventType.ACCOUNT_CREATED, "b", "eve", 13))).size());
    }

    @Test
    void oneAddressDoingSeveralThingsIsOneIncident() {
        List<Incident> found = incidents(List.of(web("/p?id=1'+OR+'1'='1", 200, 0), web("/s?q=<script>", 200, 5)));
        assertEquals(1, found.size());
        assertEquals(2, found.get(0).alerts().size());
    }

    @Test
    void theDemoTellsTheWholeStory() throws IOException {
        var events = new ArrayList<LogEvent>();
        for (String name : List.of("auth.log", "access.log", "windows.csv")) {
            events.addAll(new LogReader(ZoneOffset.UTC).readAll(IncidentTest.class.getResourceAsStream("/demo/" + name)));
        }
        RuleBook book = RuleBook.load(Path.of("no such folder"));
        var alerts = new DetectionEngine(book.rules()).analyse(events, Settings.STANDARD);
        List<Incident> found = IncidentBuilder.build(alerts);
        assertEquals(6, found.size());
        assertEquals("Account taken over: backup", found.get(0).title());
        assertEquals(10, found.get(0).alerts().size());
        assertEquals(8, found.get(0).stages().size());
        assertEquals(alerts.size(), found.stream().mapToInt(i -> i.alerts().size()).sum());
        assertTrue(incidents(List.of()).isEmpty());
    }
}
