package socdesk.detect;

import socdesk.model.Alert;
import socdesk.model.EventType;
import socdesk.model.Incident;
import socdesk.model.LogEvent;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * Joins alerts that look like one attack. Two alerts are joined if they are less than 12 hours
 * apart and share an address, or share an account the attacker used.
 */
public final class IncidentBuilder {
    private static final Duration GAP = Duration.ofHours(12);
    // Many unrelated things happen as these, so they say nothing about who did it.
    private static final Set<String> SHARED = Set.of("", "-", "root", "system", "local service", "network service");

    private IncidentBuilder() {
    }

    /** Returns the incidents, most serious first, then those that got furthest, then newest. */
    public static List<Incident> build(List<Alert> alerts) {
        List<Alert> inOrder = alerts.stream().sorted(Comparator.comparing(Alert::first)
                .thenComparing(Alert::severity).thenComparing(Alert::id)).toList();
        int[] group = new int[inOrder.size()];
        var lastWith = new HashMap<String, Integer>(); // the latest alert seen with each address or account
        for (int i = 0; i < group.length; i++) {
            group[i] = i;
            Alert alert = inOrder.get(i);
            for (String clue : clues(alert)) {
                Integer earlier = lastWith.get(clue);
                if (earlier != null && close(inOrder.get(earlier), alert)) {
                    group[root(group, i)] = root(group, earlier);
                }
                if (earlier == null || !inOrder.get(earlier).last().isAfter(alert.last())) {
                    lastWith.put(clue, i);
                }
            }
        }
        var members = new TreeMap<Integer, List<Alert>>();
        for (int i = 0; i < group.length; i++) {
            members.computeIfAbsent(root(group, i), k -> new ArrayList<>()).add(inOrder.get(i));
        }
        return members.values().stream().map(IncidentBuilder::describe)
                .sorted(Comparator.comparing(Incident::severity)
                        .thenComparing(incident -> incident.stages().size())
                        .thenComparing(Incident::last).reversed())
                .toList();
    }

    /** Follows the links to the alert that stands for the whole group, shortening the path on the way. */
    private static int root(int[] group, int i) {
        while (group[i] != i) {
            group[i] = group[group[i]];
            i = group[i];
        }
        return i;
    }

    private static boolean close(Alert earlier, Alert later) {
        LocalDateTime end = earlier.last();
        return later.first().isBefore(end) || Duration.between(end, later.first()).compareTo(GAP) <= 0;
    }

    private static Set<String> clues(Alert alert) {
        var clues = new TreeSet<String>();
        addresses(alert).forEach(ip -> clues.add("address " + ip));
        accounts(alert).forEach(user -> clues.add("account " + user.toLowerCase(Locale.ROOT)));
        return clues;
    }

    private static Set<String> addresses(Alert alert) {
        var addresses = new TreeSet<String>();
        for (LogEvent event : alert.evidence()) {
            if (!event.ip().isEmpty()) {
                addresses.add(event.ip());
            }
        }
        return addresses;
    }

    /** Accounts that did something. Accounts that were only guessed at are left out, or every attack would join up. */
    private static Set<String> accounts(Alert alert) {
        var accounts = new TreeSet<String>(String.CASE_INSENSITIVE_ORDER);
        for (LogEvent event : alert.evidence()) {
            if (event.type() != EventType.LOGIN_FAILED && event.type() != EventType.WEB_REQUEST
                    && event.type() != EventType.ACCOUNT_LOCKED) {
                for (String user : List.of(event.user(), event.actor())) {
                    if (!SHARED.contains(user.toLowerCase(Locale.ROOT)) && !user.endsWith("$")) {
                        accounts.add(user);
                    }
                }
            }
        }
        return accounts;
    }

    private static Incident describe(List<Alert> alerts) {
        var addresses = new TreeSet<String>();
        var accounts = new TreeSet<String>(String.CASE_INSENSITIVE_ORDER);
        alerts.forEach(alert -> {
            addresses.addAll(addresses(alert));
            accounts.addAll(accounts(alert));
        });
        Alert worst = alerts.stream().max(Comparator.comparing(Alert::severity)).orElseThrow();
        Map<String, Alert> rules = new HashMap<>();
        alerts.forEach(alert -> rules.putIfAbsent(alert.rule(), alert));
        Alert takenOver = rules.get("Login after password guessing");
        String title = takenOver != null
                ? "Account taken over: " + LoginAttackRule.names(takenOver.evidence())
                : worst.rule() + ": " + worst.who();
        return new Incident(title, List.copyOf(alerts), addresses, accounts);
    }
}
