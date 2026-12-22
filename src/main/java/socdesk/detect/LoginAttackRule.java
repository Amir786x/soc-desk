package socdesk.detect;

import socdesk.model.Alert;
import socdesk.model.EventType;
import socdesk.model.LogEvent;
import socdesk.model.Settings;
import socdesk.model.Severity;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/** Finds one address guessing passwords, and whether it got in. */
public class LoginAttackRule implements Rule {
    private static final int SPRAY_ACCOUNTS = 5;
    private static final int SPRAY_TRIES_EACH = 3;

    @Override
    public List<RuleInfo> about() {
        return List.of(
                RuleInfo.builtIn("Brute force", Severity.HIGH, "T1110.001 Password Guessing",
                        "One address fails to log in many times."),
                RuleInfo.builtIn("Password spraying", Severity.HIGH, "T1110.003 Password Spraying",
                        "One address tries a few passwords on many accounts, to avoid locking them."),
                RuleInfo.builtIn("Login after password guessing", Severity.CRITICAL, "T1078 Valid Accounts",
                        "An address that was guessing passwords gets in."));
    }

    @Override
    public List<Alert> check(List<LogEvent> events, Settings settings) {
        Duration window = Duration.ofMinutes(settings.windowMinutes());
        Map<String, List<LogEvent>> failures =
                Bursts.group(events, e -> e.type() == EventType.LOGIN_FAILED, LogEvent::ip);
        Map<String, List<LogEvent>> logins =
                Bursts.group(events, e -> e.type() == EventType.LOGIN_OK, LogEvent::ip);

        var alerts = new ArrayList<Alert>();
        failures.forEach((ip, failed) -> {
            for (List<LogEvent> burst : Bursts.find(failed, settings.failedLogins(), window)) {
                alerts.add(guessing(ip, burst));

                LocalDateTime began = burst.get(settings.failedLogins() - 1).time();
                LocalDateTime end = burst.get(burst.size() - 1).time().plus(window);
                List<LogEvent> gotIn = logins.getOrDefault(ip, List.of()).stream()
                        .filter(e -> !e.time().isBefore(began) && !e.time().isAfter(end))
                        .toList();
                if (!gotIn.isEmpty()) {
                    alerts.add(new Alert("Login after password guessing", Severity.CRITICAL, ip,
                            "T1078 Valid Accounts",
                            burst.size() + " failed logins, then a successful login as " + names(gotIn) + ".",
                            "Treat the account as compromised. Disable it, end its sessions and check what it did next.",
                            gotIn));
                }
            }
        });
        return alerts;
    }

    private static Alert guessing(String ip, List<LogEvent> burst) {
        Map<String, Long> triesEach = burst.stream()
                .collect(Collectors.groupingBy(LogEvent::user, Collectors.counting()));
        // A few guesses at many accounts avoids lockouts, so it needs a different response.
        if (triesEach.size() >= SPRAY_ACCOUNTS && Collections.max(triesEach.values()) <= SPRAY_TRIES_EACH) {
            return new Alert("Password spraying", Severity.HIGH, ip, "T1110.003 Password Spraying",
                    burst.size() + " failed logins spread over " + triesEach.size() + " accounts.",
                    "Block the address, then check every account it tried for later logins from anywhere.",
                    burst);
        }
        return new Alert("Brute force", Severity.HIGH, ip, "T1110.001 Password Guessing",
                burst.size() + " failed logins for " + names(burst) + ".",
                "Block the address and make sure the targeted accounts use strong passwords and MFA.",
                burst);
    }

    static String names(List<LogEvent> events) {
        List<String> names = events.stream().map(LogEvent::user).distinct().sorted().toList();
        String shown = names.stream().limit(5).collect(Collectors.joining(", "));
        return names.size() > 5 ? shown + " and " + (names.size() - 5) + " more" : shown;
    }
}
