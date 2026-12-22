package socdesk.detect;

import socdesk.model.Alert;
import socdesk.model.LogEvent;
import socdesk.model.Settings;

import java.util.Comparator;
import java.util.List;

/** Runs every rule over the events. */
public class DetectionEngine {
    private final List<Rule> rules = List.of(new LoginAttackRule(), new ManyAddressesRule(),
            new WebAttackRule(), new ScannerRule(), new WindowsChangeRule());

    /** Returns the alerts, most serious first and then newest first. */
    public List<Alert> analyse(List<LogEvent> events, Settings settings) {
        List<LogEvent> inOrder = events.stream().sorted(Comparator.comparing(LogEvent::time)).toList();
        return rules.stream()
                .flatMap(rule -> rule.check(inOrder, settings).stream())
                .filter(alert -> !settings.ignored().contains(alert.who()))
                .sorted(Comparator.comparing(Alert::severity).thenComparing(Alert::last).reversed())
                .toList();
    }
}
