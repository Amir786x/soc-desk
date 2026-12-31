package socdesk.model;

import java.util.Map;

/** The stages of an attack, from MITRE ATT&CK, in the order they usually happen. */
public enum Tactic {
    RECONNAISSANCE("Reconnaissance", "Recon"),
    INITIAL_ACCESS("Initial Access", "Access"),
    EXECUTION("Execution", "Execute"),
    PERSISTENCE("Persistence", "Persist"),
    PRIVILEGE_ESCALATION("Privilege Escalation", "Elevate"),
    DEFENSE_EVASION("Defense Evasion", "Hide"),
    CREDENTIAL_ACCESS("Credential Access", "Creds"),
    DISCOVERY("Discovery", "Explore"),
    LATERAL_MOVEMENT("Lateral Movement", "Spread"),
    COLLECTION("Collection", "Collect"),
    COMMAND_AND_CONTROL("Command and Control", "Control"),
    EXFILTRATION("Exfiltration", "Steal"),
    IMPACT("Impact", "Impact"),
    OTHER("Other", "Other");

    private static final Map<String, Tactic> BY_TECHNIQUE = Map.ofEntries(
            Map.entry("T1595", RECONNAISSANCE), Map.entry("T1190", INITIAL_ACCESS), Map.entry("T1078", INITIAL_ACCESS),
            Map.entry("T1059", EXECUTION), Map.entry("T1204", EXECUTION), Map.entry("T1136", PERSISTENCE),
            Map.entry("T1098", PERSISTENCE), Map.entry("T1543", PERSISTENCE), Map.entry("T1053", PERSISTENCE),
            Map.entry("T1505", PERSISTENCE), Map.entry("T1548", PRIVILEGE_ESCALATION), Map.entry("T1070", DEFENSE_EVASION),
            Map.entry("T1562", DEFENSE_EVASION), Map.entry("T1003", CREDENTIAL_ACCESS), Map.entry("T1110", CREDENTIAL_ACCESS),
            Map.entry("T1552", CREDENTIAL_ACCESS), Map.entry("T1033", DISCOVERY), Map.entry("T1087", DISCOVERY),
            Map.entry("T1021", LATERAL_MOVEMENT), Map.entry("T1105", COMMAND_AND_CONTROL), Map.entry("T1490", IMPACT),
            Map.entry("T1046", DISCOVERY), Map.entry("T1565", IMPACT));

    private final String label;
    private final String shortLabel;

    Tactic(String label, String shortLabel) {
        this.label = label;
        this.shortLabel = shortLabel;
    }

    /** @param technique such as "T1110.001 Password Guessing" */
    public static Tactic ofTechnique(String technique) {
        return BY_TECHNIQUE.getOrDefault(technique.split("[. ]", 2)[0], OTHER);
    }

    /** @param tag from a Sigma rule, such as "attack.initial-access"; gives OTHER if it is not a tactic */
    public static Tactic ofTag(String tag) {
        for (Tactic tactic : values()) {
            if (tag.equalsIgnoreCase("attack." + tactic.label.replace(' ', '-'))
                    || tag.equalsIgnoreCase("attack." + tactic.label.replace(' ', '_'))) {
                return tactic;
            }
        }
        return OTHER;
    }

    public String shortLabel() {
        return shortLabel;
    }

    @Override
    public String toString() {
        return label;
    }
}
