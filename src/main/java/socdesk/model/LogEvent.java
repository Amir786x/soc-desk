package socdesk.model;

import java.time.LocalDateTime;

/**
 * One line of any log, in the same shape whatever system it came from.
 *
 * @param source where it came from, such as "SSH"
 * @param ip     the other computer's address, or "" if the log does not say
 * @param status the web reply code, or 0 for other events
 */
public record LogEvent(LocalDateTime time, String source, EventType type,
                       String ip, String user, String detail, int status) {
}
