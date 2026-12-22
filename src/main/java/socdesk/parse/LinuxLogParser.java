package socdesk.parse;

import socdesk.model.EventType;
import socdesk.model.LogEvent;

import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Reads a Linux auth.log or secure file: SSH logins, sudo commands and new accounts. */
public class LinuxLogParser implements LogParser {
    // The user part is greedy, so the LAST "from" is used. This stops an attacker
    // hiding by using a username such as "bob from 10.0.0.1".
    private static final Pattern LOGIN = Pattern.compile(
            "(Failed|Accepted) (\\S+) for (?:invalid user )?(.*) from (\\S+) port \\d+(?: ssh2)?(?:: .*)?");
    private static final Pattern REPEATED = Pattern.compile("message repeated (\\d{1,4}) times: \\[ (.*)]");
    // deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow
    private static final Pattern SUDO = Pattern.compile("(\\S+) : (?:.*; )?USER=\\S+ ; (?:.*; )?COMMAND=(.+)");
    private static final Pattern NEW_USER = Pattern.compile("new user: name=([^,]+),.*");
    private static final Pattern NEW_GROUP = Pattern.compile("add '([^']+)' to group '(?:sudo|wheel|admin|root)'");
    private final SyslogLine.Reader reader;

    /** Old logs leave out the year, so we start from this one. */
    public LinuxLogParser(int year, ZoneId zone) {
        reader = new SyslogLine.Reader(year, zone);
    }

    @Override
    public List<LogEvent> parse(String text) {
        return reader.read(text).map(LinuxLogParser::events).orElse(List.of());
    }

    private static List<LogEvent> events(SyslogLine line) {
        return switch (line.program()) {
            case "sshd", "sshd-session" -> login(line);
            case "sudo" -> {
                Matcher sudo = SUDO.matcher(line.message());
                yield sudo.matches() ? List.of(command(line.time(), sudo.group(1), sudo.group(2))) : List.of();
            }
            case "useradd" -> change(line, NEW_USER, EventType.ACCOUNT_CREATED);
            case "usermod", "gpasswd" -> change(line, NEW_GROUP, EventType.ADMIN_ADDED);
            default -> List.of();
        };
    }

    private static List<LogEvent> login(SyslogLine line) {
        String message = line.message();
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
        var event = new LogEvent(line.time(), "SSH", failed ? EventType.LOGIN_FAILED : EventType.LOGIN_OK,
                login.group(4), login.group(3), "Method: " + login.group(2), 0);
        return Collections.nCopies(count, event);
    }

    private static LogEvent command(LocalDateTime time, String user, String command) {
        return new LogEvent(time, "Linux", EventType.COMMAND, "", user, command, 0,
                Map.of("commandline", command, "image", command.split(" ", 2)[0]));
    }

    private static List<LogEvent> change(SyslogLine line, Pattern pattern, EventType type) {
        Matcher found = pattern.matcher(line.message());
        return found.matches()
                ? List.of(new LogEvent(line.time(), "Linux", type, "", found.group(1), line.message(), 0)) : List.of();
    }
}
