package socdesk.parse;

import java.time.DateTimeException;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.Year;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeFormatterBuilder;
import java.time.format.ResolverStyle;
import java.util.Locale;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Splits up a line from a Linux system log.
 *
 * @param program what wrote the line, such as "sshd"
 */
record SyslogLine(LocalDateTime time, String program, String message) {
    // Older Linux: Dec 21 09:14:02 web01 sshd[812]: message
    // Newer Linux: 2026-12-21T09:14:02.123+00:00 web01 sshd[812]: message
    private static final Pattern LINE = Pattern.compile(
            "(\\w{3}\\s+\\d{1,2} \\d\\d:\\d\\d:\\d\\d|\\d{4}-\\d\\d-\\d\\dT\\S+) \\S+ ([\\w.-]+)(?:\\[\\d+])?:\\s+(.*)");
    private static final DateTimeFormatter OLD_TIME = new DateTimeFormatterBuilder()
            .parseCaseInsensitive().appendPattern("uuuu MMM d HH:mm:ss").toFormatter(Locale.ENGLISH)
            .withResolverStyle(ResolverStyle.STRICT); // refuses dates such as 31 February

    /** Reads lines in order, because older logs leave out the year and it has to be worked out. */
    static class Reader {
        private final ZoneId zone;
        private int year;
        private LocalDateTime previous;

        Reader(int year, ZoneId zone) {
            this.year = year;
            this.zone = zone;
        }

        Optional<SyslogLine> read(String line) {
            Matcher parts = LINE.matcher(line);
            if (!parts.matches()) {
                return Optional.empty();
            }
            try {
                return Optional.of(new SyslogLine(time(parts.group(1)), parts.group(2), parts.group(3)));
            } catch (DateTimeException e) {
                return Optional.empty();
            }
        }

        private LocalDateTime time(String text) {
            if (Character.isDigit(text.charAt(0))) {
                return OffsetDateTime.parse(text).atZoneSameInstant(zone).toLocalDateTime();
            }
            String tidy = text.replaceAll("\\s+", " ");
            if (tidy.startsWith("Feb 29") || tidy.startsWith("feb 29")) {
                while (!Year.isLeap(year)) {
                    year--; // this day only exists in a leap year
                }
            }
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
}
