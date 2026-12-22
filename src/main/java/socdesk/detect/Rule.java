package socdesk.detect;

import socdesk.model.Alert;
import socdesk.model.LogEvent;
import socdesk.model.Settings;

import java.util.List;

/** Looks for one kind of attack. To detect something new, write another one of these. */
public interface Rule {
    /** Describes each kind of alert this can raise. */
    List<RuleInfo> about();

    /** @param events every event, oldest first */
    List<Alert> check(List<LogEvent> events, Settings settings);
}
