package socdesk.ui;

import socdesk.detect.DetectionEngine;
import socdesk.detect.IncidentBuilder;
import socdesk.detect.RuleInfo;
import socdesk.model.Alert;
import socdesk.model.Incident;
import socdesk.model.LogEvent;
import socdesk.model.Settings;
import socdesk.model.Status;
import socdesk.model.Triage;
import socdesk.parse.LogReader;
import socdesk.sigma.RuleBook;
import socdesk.store.Store;

import javax.swing.SwingWorker;
import java.io.IOException;
import java.nio.file.Path;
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
    private record Result(List<LogEvent> events, List<Alert> alerts, List<Incident> incidents) {
    }

    private final Store store;
    private final Consumer<String> problems;
    private final List<Runnable> listeners = new ArrayList<>();
    private final List<LogEvent> collected = new ArrayList<>();
    private DetectionEngine engine = new DetectionEngine(List.of());
    private List<String> ruleProblems = List.of();
    private Result result = new Result(List.of(), List.of(), List.of());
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
        reloadRules();
    }

    void reloadRules() {
        try {
            RuleBook book = RuleBook.load(rulesFolder());
            engine = new DetectionEngine(book.rules());
            ruleProblems = book.problems();
        } catch (IOException e) {
            problems.accept("The rules could not be read. " + e.getMessage());
        }
        analyse();
    }

    Path rulesFolder() {
        return store.rulesFolder();
    }

    void report(String problem) {
        problems.accept(problem);
    }

    void whenChanged(Runnable listener) {
        listeners.add(listener);
    }

    /** Every checked event, oldest first. */
    List<LogEvent> events() {
        return result.events();
    }

    List<Alert> alerts() {
        return result.alerts();
    }

    List<Incident> incidents() {
        return result.incidents();
    }

    long openIn(Incident incident) {
        return incident.alerts().stream().filter(a -> triageOf(a).status().isOpen()).count();
    }

    List<RuleInfo> rules() {
        return engine.about();
    }

    List<String> ruleProblems() {
        return ruleProblems;
    }

    boolean isOn(RuleInfo rule) {
        return !settings.rulesOff().contains(rule.name());
    }

    long alertsFrom(RuleInfo rule) {
        return alerts().stream().filter(a -> a.rule().equals(rule.name())).count();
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
        return alerts().stream().filter(a -> triageOf(a).status() == status).count();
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
        return save(Map.of(alert.id(), decision));
    }

    /** Gives every alert the same status, keeping the notes already written about each one. */
    boolean decideAll(List<Alert> alerts, Status status) {
        var changes = new HashMap<String, Triage>();
        alerts.forEach(alert -> changes.put(alert.id(), new Triage(status, triageOf(alert).note())));
        return save(changes);
    }

    private boolean save(Map<String, Triage> changes) {
        var updated = new HashMap<>(triage);
        updated.putAll(changes);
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
        DetectionEngine checker = engine;
        new SwingWorker<Result, Void>() {
            @Override
            protected Result doInBackground() {
                List<LogEvent> sorted = toCheck.stream().sorted(Comparator.comparing(LogEvent::time)).toList();
                List<Alert> alerts = checker.analyse(sorted, using);
                return new Result(sorted, alerts, IncidentBuilder.build(alerts));
            }

            @Override
            protected void done() {
                busy = false;
                try {
                    result = get();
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
