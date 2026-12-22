package socdesk.model;

import java.time.LocalDateTime;
import java.util.List;

/**
 * Something an analyst should look at.
 *
 * @param rule      what was detected, such as "Brute force"
 * @param who       the address or account behind it
 * @param tactic    the stage of an attack this belongs to
 * @param technique the matching MITRE ATT&CK technique
 * @param evidence  every event that led to this alert, oldest first
 */
public record Alert(String rule, Severity severity, String who, Tactic tactic, String technique,
                    String summary, String advice, List<LogEvent> evidence) {
    public Alert {
        evidence = List.copyOf(evidence);
    }

    public Alert(String rule, Severity severity, String who, String technique,
                 String summary, String advice, List<LogEvent> evidence) {
        this(rule, severity, who, Tactic.ofTechnique(technique), technique, summary, advice, evidence);
    }

    public LocalDateTime first() {
        return evidence.get(0).time();
    }

    public LocalDateTime last() {
        return evidence.get(evidence.size() - 1).time();
    }

    /** Stays the same when the logs are checked again, so notes stay with the right alert. */
    public String id() {
        return rule + "|" + who + "|" + first();
    }
}
