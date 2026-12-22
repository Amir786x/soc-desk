package socdesk.model;

import java.util.Set;
import java.util.TreeSet;

/**
 * The limits used by the rules.
 *
 * @param failedLogins  failed logins that count as an attack
 * @param windowMinutes how close together they must be
 * @param missingPages  "not found" replies that count as scanning
 * @param ignored       addresses that never raise alerts, such as your own scanner
 */
public record Settings(int failedLogins, int windowMinutes, int missingPages, Set<String> ignored) {
    public static final Settings STANDARD = new Settings(5, 5, 20, Set.of());

    public Settings {
        if (failedLogins < 2 || windowMinutes < 1 || missingPages < 2) {
            throw new IllegalArgumentException("The limits are too low.");
        }
        ignored = Set.copyOf(ignored);
    }

    public Settings ignoring(String who) {
        var updated = new TreeSet<>(ignored);
        updated.add(who);
        return new Settings(failedLogins, windowMinutes, missingPages, updated);
    }
}
