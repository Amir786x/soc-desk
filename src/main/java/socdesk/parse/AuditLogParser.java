package socdesk.parse;

import socdesk.model.EventType;
import socdesk.model.LogEvent;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Reads Linux audit logs (/var/log/audit/audit.log) written by auditd rules that end in a key (-k).
 *
 * <p>One action is spread over several lines that share a number, such as a SYSCALL line followed by the
 * EXECVE line with the full command. This keeps the SYSCALL line until the command arrives, so one reader
 * must be used for one file, as LogReader already says.
 */
public class AuditLogParser implements LogParser {
    // type=SYSCALL msg=audit(1798689914.886:321): ... auid=1000 uid=0 ... comm="useradd" exe="/usr/sbin/useradd" key="user_creation"
    private static final Pattern RECORD = Pattern.compile("type=(\\w+) msg=audit\\((\\d+)\\.(\\d+):(\\d+)\\): (.*)");
    private static final Pattern FIELD = Pattern.compile("(\\w+)=(\"[^\"]*\"|\\S+)");
    /** auditd puts readable names after this separator, such as AUID="amir" */
    private static final char NAMES = '\u001d';
    private static final int EXECVE = 59;
    private static final int KEEP = 64; // actions waiting for their command; any more were never finished

    private final ZoneId zone;
    private final Map<String, Map<String, String>> waiting = new HashMap<>();

    public AuditLogParser(ZoneId zone) {
        this.zone = zone;
    }

    @Override
    public List<LogEvent> parse(String line) {
        Matcher record = RECORD.matcher(line);
        if (!record.matches()) {
            return List.of();
        }
        String serial = record.group(4);
        Map<String, String> fields = fields(record.group(5));
        LocalDateTime time = LocalDateTime.ofInstant(Instant.ofEpochSecond(Long.parseLong(record.group(2))), zone);
        switch (record.group(1)) {
            case "SYSCALL" -> {
                String key = unquote(fields.getOrDefault("key", ""));
                if (key.isEmpty() || key.equals("(null)") || !"yes".equals(fields.get("success"))) {
                    return List.of();
                }
                fields.put("time", time.toString());
                if (number(fields.get("syscall")) == EXECVE) {
                    if (waiting.size() >= KEEP) {
                        waiting.clear();
                    }
                    waiting.put(serial, fields);
                    return List.of();
                }
                return List.of(event(time, fields, ""));
            }
            case "EXECVE" -> {
                Map<String, String> syscall = waiting.remove(serial);
                return syscall == null ? List.of() : List.of(event(time, syscall, command(fields)));
            }
            case "PATH" -> {
                return List.of(); // the file name is already in the rule's key and the program's name
            }
            default -> {
                return List.of(); // CONFIG_CHANGE, PROCTITLE and the rest
            }
        }
    }

    private LogEvent event(LocalDateTime time, Map<String, String> syscall, String command) {
        String key = unquote(syscall.get("key"));
        String actor = syscall.getOrDefault("AUID", syscall.getOrDefault("auid", ""));
        if (actor.equals("unset") || actor.equals("4294967295")) {
            actor = ""; // a service, not a person who logged in
        }
        String program = unquote(syscall.getOrDefault("exe", ""));
        var out = new HashMap<String, String>();
        out.put("key", key);
        out.put("image", program); // the name Sigma rules use for the program
        out.put("commandline", command);
        out.put("subjectusername", actor);
        out.put("runasuser", syscall.getOrDefault("UID", syscall.getOrDefault("uid", "")));
        String[] words = command.split(" ");
        String target = words.length > 1 ? words[words.length - 1] : "";
        EventType type = type(key, command);
        String user = type == EventType.ACCOUNT_CREATED || type == EventType.ADMIN_ADDED ? target : actor;
        String detail = command.isEmpty() ? program + " changed something watched by " + key : command;
        return new LogEvent(time, "Linux audit", type, "", user, detail, 0, out);
    }

    /** What the rule key and the command mean. The keys are the ones in the lab's soc-lab.rules. */
    static EventType type(String key, String command) {
        boolean intoSudo = command.matches(".*\\busermod\\b.*-\\w*G\\w*\\s+\\S*\\bsudo\\b.*")
                || command.matches(".*\\bgpasswd\\b.*-a\\s+\\S+\\s+sudo\\b.*");
        return switch (key) {
            case "user_creation" -> command.startsWith("useradd") || command.startsWith("adduser")
                    ? EventType.ACCOUNT_CREATED : EventType.FILE_CHANGED;
            case "user_change" -> intoSudo ? EventType.ADMIN_ADDED : EventType.FILE_CHANGED;
            case "sudo_change" -> EventType.SUDO_CHANGED;
            case "persistence" -> EventType.TASK_ADDED;
            case "log_tampering" -> EventType.LOG_CHANGED;
            default -> intoSudo ? EventType.ADMIN_ADDED : EventType.FILE_CHANGED;
        };
    }

    private static Map<String, String> fields(String text) {
        var fields = new HashMap<String, String>();
        int names = text.indexOf(NAMES);
        addFields(names < 0 ? text : text.substring(0, names), fields);
        if (names >= 0) {
            var readable = new HashMap<String, String>();
            addFields(text.substring(names + 1), readable);
            readable.forEach((name, value) -> fields.put(name, unquote(value))); // AUID, UID, ...
        }
        return fields;
    }

    private static void addFields(String text, Map<String, String> into) {
        Matcher field = FIELD.matcher(text);
        while (field.find()) {
            into.putIfAbsent(field.group(1), field.group(2));
        }
    }

    /** a0="useradd" a1="-m" ... becomes useradd -m ... Arguments auditd wrote in hex are decoded. */
    private static String command(Map<String, String> execve) {
        var words = new ArrayList<String>();
        for (int i = 0; i < Math.min(number(execve.get("argc")), 64); i++) {
            String word = execve.get("a" + i);
            if (word != null) {
                words.add(word.startsWith("\"") ? unquote(word) : hex(word));
            }
        }
        return String.join(" ", words);
    }

    private static String hex(String text) {
        if (!text.matches("(?:[0-9A-Fa-f]{2})+") || text.length() > 4000) {
            return text;
        }
        var bytes = new byte[text.length() / 2];
        for (int i = 0; i < bytes.length; i++) {
            bytes[i] = (byte) Integer.parseInt(text.substring(i * 2, i * 2 + 2), 16);
        }
        return new String(bytes, java.nio.charset.StandardCharsets.UTF_8).replace('\0', ' ').strip();
    }

    private static String unquote(String text) {
        return text != null && text.length() >= 2 && text.startsWith("\"") && text.endsWith("\"")
                ? text.substring(1, text.length() - 1) : text == null ? "" : text;
    }

    private static int number(String text) {
        try {
            return Integer.parseInt(text == null ? "" : text);
        } catch (NumberFormatException e) {
            return -1;
        }
    }
}
