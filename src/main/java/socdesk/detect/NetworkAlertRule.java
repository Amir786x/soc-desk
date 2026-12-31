package socdesk.detect;

import socdesk.model.Alert;
import socdesk.model.EventType;
import socdesk.model.LogEvent;
import socdesk.model.Settings;
import socdesk.model.Severity;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Turns Suricata's network alerts into soc-desk alerts, so they are joined into incidents with the
 * logins and changes from the same address. One alert per address and Suricata rule.
 */
public class NetworkAlertRule implements Rule {
    @Override
    public List<RuleInfo> about() {
        return List.of(RuleInfo.builtIn("Network alert (Suricata)", Severity.MEDIUM, "Set by the Suricata rule",
                "Suricata saw traffic that matched one of its rules. Read from eve.json."));
    }

    @Override
    public List<Alert> check(List<LogEvent> events, Settings settings) {
        Map<String, List<LogEvent>> groups = new LinkedHashMap<>();
        for (LogEvent event : events) {
            if (event.type() == EventType.NETWORK_ALERT) {
                String rule = event.fields().getOrDefault("signature_id", "");
                groups.computeIfAbsent(event.ip() + "|" + rule, key -> new ArrayList<>()).add(event);
            }
        }
        var alerts = new ArrayList<Alert>();
        for (List<LogEvent> group : groups.values()) {
            LogEvent first = group.get(0);
            Map<String, String> fields = first.fields();
            String signature = fields.getOrDefault("signature", "Suricata alert");
            String technique = fields.getOrDefault("technique", "");
            String who = first.ip().isEmpty() ? "unknown address" : first.ip();
            String times = group.size() == 1 ? "once" : group.size() + " times";
            alerts.add(new Alert(signature, severity(fields.get("severity")), who,
                    technique.isEmpty() ? "Not mapped" : technique,
                    "Suricata rule " + fields.getOrDefault("signature_id", "?") + " matched traffic from " + who
                            + " to port " + fields.getOrDefault("dest_port", "?") + ", " + times + ".",
                    "Check what else " + who + " did around this time, and block it if it is not yours.", group));
        }
        return alerts;
    }

    /** Suricata's severity: 1 is the most serious. */
    static Severity severity(String value) {
        return switch (value == null ? "" : value) {
            case "1" -> Severity.HIGH;
            case "3", "4" -> Severity.LOW;
            default -> Severity.MEDIUM;
        };
    }
}
