package socdesk.detect;

import socdesk.model.Alert;
import socdesk.model.EventType;
import socdesk.model.LogEvent;
import socdesk.model.Settings;
import socdesk.model.Severity;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

/** Finds one account attacked from many addresses, which a rule for each address would miss. */
public class ManyAddressesRule implements Rule {
    private static final int ADDRESSES = 5;

    @Override
    public List<RuleInfo> about() {
        return List.of(
                RuleInfo.builtIn("Attack from many addresses", Severity.HIGH, "T1110 Brute Force",
                        "One account is attacked from many addresses at once."));
    }

    @Override
    public List<Alert> check(List<LogEvent> events, Settings settings) {
        Duration window = Duration.ofMinutes(settings.windowMinutes());
        var alerts = new ArrayList<Alert>();
        Bursts.group(events, e -> e.type() == EventType.LOGIN_FAILED && !e.ip().isEmpty(), LogEvent::user)
                .forEach((user, failed) -> {
                    for (List<LogEvent> burst : Bursts.find(failed, settings.failedLogins(), window)) {
                        long addresses = burst.stream().map(LogEvent::ip).distinct().count();
                        if (addresses >= ADDRESSES) {
                            alerts.add(new Alert("Attack from many addresses", Severity.HIGH, user,
                                    "T1110 Brute Force",
                                    burst.size() + " failed logins for " + user + " from " + addresses + " addresses.",
                                    "Blocking one address will not help. Protect the account with MFA and reset its password.",
                                    burst));
                        }
                    }
                });
        return alerts;
    }
}
