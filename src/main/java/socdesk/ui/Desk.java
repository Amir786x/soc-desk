package socdesk.ui;

import socdesk.detect.DetectionEngine;
import socdesk.model.Alert;
import socdesk.model.LogEvent;
import socdesk.model.Settings;
import socdesk.model.Status;
import socdesk.model.Triage;
import socdesk.parse.LogReader;
import socdesk.store.Store;

import javax.swing.SwingWorker;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.function.Consumer;

/**
 * Everything the screens show. It is only used from the window's own thread, and the
 * slow part (running the rules) happens in the background.
 */
class Desk {
    private final DetectionEngine engine = new DetectionEngine();
    private final Store store;
    private final Consumer<String> problems;
    private final List<Runnable> listeners = new ArrayList<>();
    private final List<LogEvent> collected = new ArrayList<>();
    private List<LogEvent> events = List.of();
    private List<Alert> alerts = List.of();
    private Map<String, Triage> triage = new HashMap<>();
    private Settings settings = Settings.STANDARD;
    private boolean busy;
    private boolean again;

    Desk(Store store, Consumer<String> problems) {
        this.store = store;
        this.problems = problems;
    }

    void loadSaved() {
        try {
            settings = store.loadSettings();
            triage = store.loadTriage();
        } catch (IOException e) {
            problems.accept("Your saved notes or settings could not be read. " + e.getMessage());
        }
    }

    void whenChanged(Runnable listener) {
        listeners.add(listener);
    }

    /** Every checked event, oldest first. */
    List<LogEvent> events() {
        return events;
    }

    List<Alert> alerts() {
        return alerts;
    }

    Settings settings() {
        return settings;
    }

    Map<String, Triage> triage() {
        return Map.copyOf(triage);
    }

    Triage triageOf(Alert alert) {
        return triage.getOrDefault(alert.id(), Triage.NONE);
    }

    long count(Status status) {
        return alerts.stream().filter(a -> triageOf(a).status() == status).count();
    }

    void replaceEvents(List<LogEvent> newEvents) {
        collected.clear();
        addEvents(newEvents);
    }

    void addEvents(List<LogEvent> newEvents) {
        if (collected.size() + newEvents.size() > LogReader.MOST_EVENTS) {
            problems.accept("That is more than 500,000 events, so the newest ones were not added.");
            return;
        }
        collected.addAll(newEvents);
        analyse();
    }

    void changeSettings(Settings changed) {
        settings = changed;
        try {
            store.saveSettings(settings);
        } catch (IOException e) {
            problems.accept("The settings could not be saved. " + e.getMessage());
        }
        analyse();
    }

    boolean decide(Alert alert, Triage decision) {
        var updated = new HashMap<>(triage);
        updated.put(alert.id(), decision);
        try {
            store.saveTriage(updated);
        } catch (IOException e) {
            problems.accept("Your notes could not be saved. " + e.getMessage());
            return false;
        }
        triage = updated;
        listeners.forEach(Runnable::run);
        return true;
    }

    private void analyse() {
        if (busy) {
            again = true; // more arrived while the rules were running, so run them once more after
            return;
        }
        busy = true;
        List<LogEvent> toCheck = List.copyOf(collected);
        Settings using = settings;
        new SwingWorker<List<Alert>, Void>() {
            private List<LogEvent> sorted;

            @Override
            protected List<Alert> doInBackground() {
                sorted = toCheck.stream().sorted(Comparator.comparing(LogEvent::time)).toList();
                return engine.analyse(sorted, using);
            }

            @Override
            protected void done() {
                busy = false;
                try {
                    alerts = get();
                    events = sorted;
                    listeners.forEach(Runnable::run);
                } catch (ExecutionException e) {
                    problems.accept("The logs could not be checked. " + e.getCause().getMessage());
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                if (again) {
                    again = false;
                    analyse();
                }
            }
        }.execute();
    }
}
