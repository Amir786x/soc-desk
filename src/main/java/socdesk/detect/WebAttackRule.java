package socdesk.detect;

import socdesk.model.Alert;
import socdesk.model.EventType;
import socdesk.model.LogEvent;
import socdesk.model.Settings;
import socdesk.model.Severity;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/** Finds web addresses that contain attack code. */
public class WebAttackRule implements Rule {
    private record Kind(String name, String technique, String about, String advice, Pattern pattern) {
    }

    private static final List<Kind> KINDS = List.of(
            new Kind("SQL injection", "T1190 Exploit Public-Facing Application",
                    "A web address contains database commands.",
                    "Check whether the page leaked data, and make sure the code uses parameterised queries.",
                    Pattern.compile("\\bunion\\s+(?:all\\s+)?select\\b"
                            + "|\\b(?:or|and)\\s+(?:'[^']*'\\s*=\\s*'|\\d+\\s*=\\s*\\d+)"
                            + "|'\\s*(?:--|#)|;\\s*(?:drop|delete|insert|update|alter)\\s"
                            + "|\\b(?:sleep|pg_sleep|benchmark)\\s*\\(\\s*\\d|\\bwaitfor\\s+delay\\b"
                            + "|\\binformation_schema\\b")),
            new Kind("Cross-site scripting", "T1059.007 JavaScript",
                    "A web address contains script code.",
                    "Check that the page escapes what visitors type, and add a Content Security Policy.",
                    Pattern.compile("<\\s*script\\b|javascript:|[\\s\"'/]on(?:error|load|click|mouseover|focus)\\s*=")),
            new Kind("Path traversal", "T1190 Exploit Public-Facing Application",
                    "A web address tries to reach private files.",
                    "Check whether private files were sent, and only allow file names from a fixed list.",
                    Pattern.compile("(?:\\.\\.[/\\\\]){2,}|/etc/(?:passwd|shadow)\\b|\\bwin\\.ini\\b")),
            new Kind("Command injection", "T1190 Exploit Public-Facing Application",
                    "A web address contains system commands.",
                    "Check the server for new processes and files, and never pass visitor text to a command.",
                    Pattern.compile("(?:;|\\||&&|\\$\\()\\s*(?:cat|whoami|wget|curl|nc|bash|ping|powershell)\\b"
                            + "|\\$\\{jndi:")));

    @Override
    public List<RuleInfo> about() {
        return KINDS.stream().map(kind -> RuleInfo.builtIn(kind.name(), Severity.HIGH, kind.technique(), kind.about()))
                .toList();
    }

    @Override
    public List<Alert> check(List<LogEvent> events, Settings settings) {
        Duration window = Duration.ofMinutes(settings.windowMinutes());
        var alerts = new ArrayList<Alert>();
        for (Kind kind : KINDS) {
            Bursts.group(events, e -> e.type() == EventType.WEB_REQUEST
                    && kind.pattern().matcher(decode(e.detail())).find(), LogEvent::ip).forEach((ip, found) -> {
                for (List<LogEvent> burst : Bursts.find(found, 1, window)) {
                    long normal = burst.stream().filter(e -> e.status() == 200).count();
                    // A 200 reply means the page loaded, not that the attack worked.
                    alerts.add(new Alert(kind.name(), normal > 0 ? Severity.HIGH : Severity.MEDIUM, ip,
                            kind.technique(),
                            burst.size() + (burst.size() == 1 ? " attempt, " : " attempts, ")
                                    + normal + " got a normal reply (200).",
                            kind.advice(), burst));
                }
            });
        }
        return alerts;
    }

    /** Attackers hide code with encoding (%27 is '), sometimes twice, and with SQL comments. */
    static String decode(String text) {
        String decoded = decodeOnce(decodeOnce(text)).toLowerCase(Locale.ROOT);
        return decoded.replaceAll("/\\*.*?\\*/", " ");
    }

    /** Java's own decoder stops at a broken % code, which would let attackers skip the check. */
    private static String decodeOnce(String text) {
        if (text.indexOf('%') < 0 && text.indexOf('+') < 0) {
            return text;
        }
        byte[] in = text.getBytes(StandardCharsets.UTF_8);
        var out = new ByteArrayOutputStream();
        for (int i = 0; i < in.length; i++) {
            int high = i + 2 < in.length ? Character.digit(in[i + 1], 16) : -1;
            int low = i + 2 < in.length ? Character.digit(in[i + 2], 16) : -1;
            if (in[i] == '%' && high >= 0 && low >= 0) {
                out.write(high * 16 + low);
                i += 2;
            } else {
                out.write(in[i] == '+' ? ' ' : in[i]);
            }
        }
        return out.toString(StandardCharsets.UTF_8);
    }
}
