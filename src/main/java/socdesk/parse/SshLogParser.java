package socdesk.parse;

import socdesk.model.EventType;
import socdesk.model.LogEvent;

import java.time.DateTimeException;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeFormatterBuilder;
import java.time.format.ResolverStyle;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Reads SSH logins from a Linux auth.log file. */
public class SshLogParser implements LogParser {
    // Older Linux: Dec 21 09:14:02 web01 sshd[812]: message
    // Newer Linux: 2026-12-21T09:14:02.123+00:00 web01 sshd[812]: message
    private static final Pattern LINE = Pattern.compile(
            "(\\w{3}\\s+\\d{1,2} \\d\\d:\\d\\d:\\d\\d|\\d{4}-\\d\\d-\\d\\dT\\S+) \\S+ sshd(?:-session)?\\[\\d+]: (.*)");
    // The user part is greedy, so the LAST "from" is used. This stops an attacker
    // hiding by using a username such as "bob from 10.0.0.1".
    private static final Pattern LOGIN = Pattern.compile(
            "(Failed|Accepted) (\\S+) for (?:invalid user )?(.*) from (\\S+) port \\d+(?: ssh2)?(?:: .*)?");
    private static final Pattern REPEATED = Pattern.compile("message repeated (\\d{1,4}) times: \\[ (.*)]");
    private static final DateTimeFormatter OLD_TIME = new DateTimeFormatterBuilder()
            .parseCaseInsensitive().appendPattern("uuuu MMM d HH:mm:ss").toFormatter(Locale.ENGLISH)
            .withResolverStyle(ResolverStyle.STRICT); // refuses dates such as 31 February

    private int year;
    private LocalDateTime previous;

    /** Old logs leave out the year, so we start from this one. */
    public SshLogParser(int year) {
        this.year = year;
    }

    @Override
    public List<LogEvent> parse(String line) {
        Matcher parts = LINE.matcher(line);
        if (!parts.matches()) {
            return List.of();
        }
        LocalDateTime time;
        try {
            time = readTime(parts.group(1));
        } catch (DateTimeException e) {
            return List.of();
        }

        String message = parts.group(2);
        int count = 1;
        Matcher repeated = REPEATED.matcher(message);
        if (repeated.matches()) {
            count = Integer.parseInt(repeated.group(1));
            message = repeated.group(2);
        }
        Matcher login = LOGIN.matcher(message);
        if (!login.matches()) {
            return List.of();
        }
        boolean failed = login.group(1).equals("Failed");
        var event = new LogEvent(time, "SSH", failed ? EventType.LOGIN_FAILED : EventType.LOGIN_OK,
                login.group(4), login.group(3), "Method: " + login.group(2), 0);
        return Collections.nCopies(count, event);
    }

    private LocalDateTime readTime(String text) {
        if (Character.isDigit(text.charAt(0))) {
            return OffsetDateTime.parse(text).toLocalDateTime();
        }
        String tidy = text.replaceAll("\\s+", " ");
        LocalDateTime time = LocalDateTime.parse(year + " " + tidy, OLD_TIME);
        if (previous == null && time.isAfter(LocalDateTime.now().plusDays(1))) {
            time = time.withYear(--year); // a date in the future must be from last year
        } else if (previous != null && time.isBefore(previous.minusDays(180))) {
            time = time.withYear(++year); // December to January means a new year began
        }
        previous = time;
        return time;
    }
}
