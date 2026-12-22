package socdesk.model;

import java.time.LocalDateTime;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import java.util.SortedSet;

/**
 * Alerts that belong to the same attack.
 *
 * @param alerts    oldest first
 * @param addresses where it came from
 * @param accounts  accounts the attacker appears to have used or made
 */
public record Incident(String title, List<Alert> alerts, SortedSet<String> addresses, SortedSet<String> accounts) {
    public Severity severity() {
        return alerts.stream().map(Alert::severity).max(Comparator.naturalOrder()).orElseThrow();
    }

    /** The stages reached, in attack order. Reaching more of them means the attack went further. */
    public Set<Tactic> stages() {
        var stages = EnumSet.noneOf(Tactic.class);
        alerts.forEach(alert -> stages.add(alert.tactic()));
        return stages;
    }

    public LocalDateTime first() {
        return alerts.get(0).first();
    }

    public LocalDateTime last() {
        return alerts.stream().map(Alert::last).max(Comparator.naturalOrder()).orElseThrow();
    }

    /** Based on the first alert, so it stays the same while an attack is still growing. */
    public String id() {
        return alerts.get(0).id();
    }
}
