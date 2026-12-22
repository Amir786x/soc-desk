package socdesk.detect;

import socdesk.model.Alert;
import socdesk.model.EventType;
import socdesk.model.LogEvent;
import socdesk.model.Settings;
import socdesk.model.Severity;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

/** Finds tools that hunt for hidden pages by asking for hundreds that do not exist. */
public class ScannerRule implements Rule {
    @Override
    public List<RuleInfo> about() {
        return List.of(
                RuleInfo.builtIn("Website scanning", Severity.MEDIUM, "T1595.003 Wordlist Scanning",
                        "One address asks for many pages that do not exist."));
    }

    @Override
    public List<Alert> check(List<LogEvent> events, Settings settings) {
        Duration window = Duration.ofMinutes(settings.windowMinutes());
        var alerts = new ArrayList<Alert>();
        Bursts.group(events, e -> e.type() == EventType.WEB_REQUEST && e.status() == 404, LogEvent::ip)
                .forEach((ip, missing) -> {
                    for (List<LogEvent> burst : Bursts.find(missing, settings.missingPages(), window)) {
                        alerts.add(new Alert("Website scanning", Severity.MEDIUM, ip,
                                "T1595.003 Wordlist Scanning",
                                burst.size() + " requests for pages that do not exist.",
                                "Check which pages it did find, then limit or block the address.", burst));
                    }
                });
        return alerts;
    }
}
