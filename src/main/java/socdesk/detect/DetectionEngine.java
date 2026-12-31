package socdesk.detect;

import socdesk.model.Alert;
import socdesk.model.LogEvent;
import socdesk.model.Settings;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/** Runs every rule over the events. */
public class DetectionEngine {
    private static final List<Rule> BUILT_IN = List.of(new LoginAttackRule(), new ManyAddressesRule(),
            new WebAttackRule(), new ScannerRule(), new SystemChangeRule(), new NetworkAlertRule());
    private final List<Rule> rules = new ArrayList<>(BUILT_IN);

    /** @param extra rules read from files */
    public DetectionEngine(List<? extends Rule> extra) {
        rules.addAll(extra);
    }

    public List<RuleInfo> about() {
        return rules.stream().flatMap(rule -> rule.about().stream()).toList();
    }

    /** Returns the alerts, most serious first and then newest first. */
    public List<Alert> analyse(List<LogEvent> events, Settings settings) {
        List<LogEvent> inOrder = events.stream().sorted(Comparator.comparing(LogEvent::time)).toList();
        return rules.parallelStream()
                .filter(rule -> rule.about().stream().anyMatch(info -> !settings.rulesOff().contains(info.name())))
                .flatMap(rule -> rule.check(inOrder, settings).stream())
                .filter(alert -> !settings.ignored().contains(alert.who()))
                .filter(alert -> !settings.rulesOff().contains(alert.rule()))
                .sorted(Comparator.comparing(Alert::severity).thenComparing(Alert::last).reversed())
                .toList();
    }
}
