package socdesk.detect;

import socdesk.model.Alert;
import socdesk.model.LogEvent;
import socdesk.model.Settings;
import socdesk.model.Severity;

import java.util.ArrayList;
import java.util.List;

/** Reports changes that attackers make to keep access or hide. */
public class SystemChangeRule implements Rule {
    @Override
    public List<RuleInfo> about() {
        return List.of(
                RuleInfo.builtIn("New account", Severity.LOW, "T1136 Create Account",
                        "An account was created."),
                RuleInfo.builtIn("New administrator", Severity.HIGH, "T1098 Account Manipulation",
                        "An account was given administrator rights."),
                RuleInfo.builtIn("Security log cleared", Severity.CRITICAL, "T1070.001 Clear Windows Event Logs",
                        "The Windows Security log was wiped."));
    }

    @Override
    public List<Alert> check(List<LogEvent> events, Settings settings) {
        var alerts = new ArrayList<Alert>();
        for (LogEvent event : events) {
            String user = event.user().isEmpty() ? "unknown user" : event.user();
            switch (event.type()) {
                case ACCOUNT_CREATED -> alerts.add(new Alert("New account", Severity.LOW, user,
                        "T1136 Create Account", "The account " + user + " was created.",
                        "Check that someone in IT asked for this account.", List.of(event)));
                case ADMIN_ADDED -> alerts.add(new Alert("New administrator", Severity.HIGH, user,
                        "T1098 Account Manipulation", user + " was given administrator rights.",
                        "Confirm this was approved. If not, remove the rights and disable the account.", List.of(event)));
                case LOG_CLEARED -> alerts.add(new Alert("Security log cleared", Severity.CRITICAL, user,
                        "T1070.001 Clear Windows Event Logs", user + " wiped the Windows Security log.",
                        "This is rarely innocent. Isolate the computer and look for copies of the log elsewhere.",
                        List.of(event)));
                default -> { }
            }
        }
        return alerts;
    }
}
