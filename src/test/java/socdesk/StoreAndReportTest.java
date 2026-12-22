package socdesk;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import socdesk.detect.DetectionEngine;
import socdesk.detect.IncidentBuilder;
import socdesk.model.Alert;
import socdesk.model.LogEvent;
import socdesk.model.Settings;
import socdesk.model.Status;
import socdesk.model.Triage;
import socdesk.report.HtmlReport;
import socdesk.store.Store;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class StoreAndReportTest {
    @TempDir
    Path folder;

    @Test
    void notesAndSettingsAreRemembered() throws IOException {
        var store = new Store(folder.resolve("new"));
        assertEquals(Map.of(), store.loadTriage());
        assertEquals(Settings.STANDARD, store.loadSettings());

        var notes = Map.of("Brute force|a = b:c|2026", new Triage(Status.REAL_ATTACK, "Line 1\nLine 2 \u00e9 # ="));
        var settings = new Settings(9, 3, 50, Set.of("10.0.0.1", "10.0.0.2"), Set.of("Brute force"));
        store.saveTriage(notes);
        store.saveSettings(settings);
        assertEquals(notes, store.loadTriage());
        assertEquals(settings, store.loadSettings());
    }

    @Test
    void damagedFilesGiveAClearError() throws IOException {
        Files.writeString(folder.resolve("triage.properties"), "a=NONSENSE");
        Files.writeString(folder.resolve("settings.properties"), "failedLogins=lots");
        var store = new Store(folder);
        assertThrows(IOException.class, store::loadTriage);
        assertThrows(IOException.class, store::loadSettings);
    }

    @Test
    void attackersCannotPutCodeInTheReport() {
        List<LogEvent> events = TestEvents.failures(12, "203.0.113.9", "<script>alert(1)</script>", 5);
        List<Alert> alerts = new DetectionEngine(List.of()).analyse(events, Settings.STANDARD);
        var notes = Map.of(alerts.get(0).id(), new Triage(Status.INVESTIGATING, "<img src=x>"));
        String page = HtmlReport.write(events, IncidentBuilder.build(alerts), notes, TestEvents.NOON);
        assertFalse(page.contains("<script") || page.contains("<img"));
        assertTrue(page.contains("Showing the first 10 of 12 events."));
        assertTrue(page.contains("Investigating"));
    }
}
