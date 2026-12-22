package socdesk.model;

import java.time.LocalDateTime;
import java.util.Map;

/**
 * One line of any log, in the same shape whatever system it came from.
 *
 * @param source where it came from: "SSH", "Linux", "Web" or "Windows"
 * @param ip     the other computer's address, or "" if the log does not say
 * @param user   the account it happened to, or the account that ran a command
 * @param status the web reply code, or 0 for other events
 * @param fields anything else the log said, under the lower-case names that Sigma rules use
 */
public record LogEvent(LocalDateTime time, String source, EventType type,
                       String ip, String user, String detail, int status, Map<String, String> fields) {
    public LogEvent {
        fields = Map.copyOf(fields);
    }

    public LogEvent(LocalDateTime time, String source, EventType type,
                    String ip, String user, String detail, int status) {
        this(time, source, type, ip, user, detail, status, Map.of());
    }

    /** The account that did this, which is not always the account it was done to. */
    public String actor() {
        return fields.getOrDefault("subjectusername", user);
    }
}
