package socdesk.detect;

import socdesk.model.Alert;
import socdesk.model.LogEvent;
import socdesk.model.Settings;
import socdesk.model.Severity;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/** Reports changes that attackers make to keep access or hide. */
public class SystemChangeRule implements Rule {
    /** These write logs as part of installing software, which is not tampering. */
    private static final Set<String> INSTALLERS = Set.of("apt", "apt-get", "dpkg", "unattended-upgrade", "snapd");
    /** Account tools change /etc/passwd and the rest every time, and already raise their own alerts. */
    private static final Set<String> ACCOUNT_TOOLS = Set.of("useradd", "usermod", "userdel", "groupadd", "groupdel",
            "gpasswd", "passwd", "chpasswd", "adduser", "deluser");

    @Override
    public List<RuleInfo> about() {
        return List.of(
                RuleInfo.builtIn("New account", Severity.LOW, "T1136 Create Account",
                        "An account was created."),
                RuleInfo.builtIn("New administrator", Severity.HIGH, "T1098 Account Manipulation",
                        "An account was given administrator rights."),
                RuleInfo.builtIn("Security log cleared", Severity.CRITICAL, "T1070.001 Clear Windows Event Logs",
                        "The Windows Security log was wiped."),
                RuleInfo.builtIn("Admin rules changed", Severity.HIGH, "T1548.003 Sudo and Sudo Caching",
                        "Someone changed who can use sudo on Linux."),
                RuleInfo.builtIn("Scheduled job or service added", Severity.MEDIUM, "T1053.003 Cron",
                        "A cron job or systemd service was added or changed on Linux."),
                RuleInfo.builtIn("Watched file changed", Severity.MEDIUM, "T1565.001 Stored Data Manipulation",
                        "A file watched by auditd was changed."),
                RuleInfo.builtIn("Log changed by a person", Severity.HIGH, "T1070.002 Clear Linux or Mac System Logs",
                        "A logged-in person changed or deleted a Linux log."));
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
                case SUDO_CHANGED -> alerts.add(new Alert("Admin rules changed", Severity.HIGH, user,
                        "T1548.003 Sudo and Sudo Caching", user + " changed the sudo rules with " + program(event) + ".",
                        "Read /etc/sudoers.d for new lines, such as NOPASSWD:ALL, and remove any nobody approved.",
                        List.of(event)));
                case TASK_ADDED -> {
                    if (event.source().equals("Linux audit")) { // Windows tasks are left to the Sigma rules
                        alerts.add(new Alert("Scheduled job or service added", Severity.MEDIUM, user,
                        "T1053.003 Cron", user + " added or changed a scheduled job or service with " + program(event) + ".",
                        "Look in /etc/cron.d and /etc/systemd/system for anything that runs a script nobody knows.",
                        List.of(event)));
                    }
                }
                case FILE_CHANGED -> {
                    if (!ACCOUNT_TOOLS.contains(program(event))) {
                        alerts.add(new Alert("Watched file changed", Severity.MEDIUM, user,
                        "T1565.001 Stored Data Manipulation", user + " changed a file watched as "
                        + event.fields().getOrDefault("key", "?") + ", using " + program(event) + ".",
                        "Compare the file with a known good copy.", List.of(event)));
                    }
                }
                case LOG_CHANGED -> {
                    if (!INSTALLERS.contains(program(event))) {
                        alerts.add(new Alert("Log changed by a person", Severity.HIGH, user,
                        "T1070.002 Clear Linux or Mac System Logs", user + " changed or deleted a log with " + program(event) + ".",
                        "Logs are normally written by services, not people. Find out who did this and why.",
                        List.of(event)));
                    }
                }
                default -> { }
            }
        }
        return joinRepeats(alerts);
    }

    /**
     * One command can touch a watched file many times: useradd alone writes /etc/passwd, /etc/shadow and
     * /etc/group. Alerts of the same kind, by the same person, within 10 minutes become one alert.
     */
    static List<Alert> joinRepeats(List<Alert> alerts) {
        var joined = new ArrayList<Alert>();
        for (Alert alert : alerts) {
            int at = joined.size() - 1;
            while (at >= 0 && !(joined.get(at).rule().equals(alert.rule()) && joined.get(at).who().equals(alert.who())
                    && key(joined.get(at)).equals(key(alert)))) {
                at--;
            }
            Alert last = at < 0 ? null : joined.get(at);
            boolean linux = alert.evidence().get(0).source().equals("Linux audit");
            if (linux && last != null
                    && !alert.first().isAfter(last.last().plusMinutes(10))
                    && !alert.rule().equals("New account") && !alert.rule().equals("New administrator")) {
                var evidence = new ArrayList<>(last.evidence());
                evidence.addAll(alert.evidence());
                String base = last.summary().replaceFirst(" \\(\\d+ changes\\)\\.$", "").replaceFirst("\\.$", "");
                joined.set(at, new Alert(last.rule(), last.severity(), last.who(), last.tactic(),
                        last.technique(), base + " (" + evidence.size() + " changes).",
                        last.advice(), evidence));
            } else {
                joined.add(alert);
            }
        }
        return joined;
    }

    private static String key(Alert alert) {
        return alert.evidence().get(0).fields().getOrDefault("key", "");
    }

    private static String program(LogEvent event) {
        String program = event.fields().getOrDefault("image", "");
        return program.isEmpty() ? "an unknown program" : program.substring(program.lastIndexOf('/') + 1);
    }
}
