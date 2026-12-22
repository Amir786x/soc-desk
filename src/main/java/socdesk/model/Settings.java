package socdesk.model;

import java.util.Set;
import java.util.TreeSet;

/**
 * The analyst's choices about what raises an alert.
 *
 * @param failedLogins  failed logins that count as an attack
 * @param windowMinutes how close together they must be
 * @param missingPages  "not found" replies that count as scanning
 * @param ignored       addresses and accounts that never raise alerts, such as your own scanner
 * @param rulesOff      the names of rules that have been switched off
 */
public record Settings(int failedLogins, int windowMinutes, int missingPages, Set<String> ignored,
                       Set<String> rulesOff) {
    public static final Settings STANDARD = new Settings(5, 5, 20, Set.of(), Set.of());

    public Settings {
        if (failedLogins < 2 || windowMinutes < 1 || missingPages < 2) {
            throw new IllegalArgumentException("The limits are too low.");
        }
        ignored = Set.copyOf(ignored);
        rulesOff = Set.copyOf(rulesOff);
    }

    public Settings ignoring(String who) {
        var updated = new TreeSet<>(ignored);
        updated.add(who);
        return new Settings(failedLogins, windowMinutes, missingPages, updated, rulesOff);
    }

    public Settings switching(String rule, boolean on) {
        var updated = new TreeSet<>(rulesOff);
        if (on) {
            updated.remove(rule);
        } else {
            updated.add(rule);
        }
        return new Settings(failedLogins, windowMinutes, missingPages, ignored, updated);
    }
}
