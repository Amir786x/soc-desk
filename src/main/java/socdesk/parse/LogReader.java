package socdesk.parse;

import socdesk.model.LogEvent;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Year;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.List;
import java.util.zip.GZIPInputStream;

/** Reads one log, working out by itself what kind it is. Use a new one for each file. */
public class LogReader {
    public static final int MOST_EVENTS = 500_000;
    private static final int LONGEST_LINE = 20_000; // no normal log line is longer than this
    private final List<LogParser> parsers;

    public LogReader() {
        this(ZoneId.systemDefault());
    }

    /** @param zone times that name a time zone are changed to this one, so different logs line up */
    public LogReader(ZoneId zone) {
        parsers = List.of(new SuricataParser(zone), new AuditLogParser(zone),
                new LinuxLogParser(Year.now().getValue(), zone), new WebLogParser(zone), new WindowsLogParser());
    }

    /** Reads a log file. Linux compresses old logs, so names ending in .gz are unpacked. */
    public static List<LogEvent> readFile(Path file) throws IOException {
        try (InputStream input = Files.newInputStream(file)) {
            return new LogReader().readAll(file.toString().endsWith(".gz") ? new GZIPInputStream(input) : input);
        }
    }

    public List<LogEvent> readLine(String line) {
        if (line.length() > LONGEST_LINE) {
            return List.of();
        }
        String clean = line.strip().replace("\uFEFF", ""); // Windows can add a hidden mark
        for (LogParser parser : parsers) {
            List<LogEvent> events = parser.parse(clean);
            if (!events.isEmpty()) {
                return events;
            }
        }
        return List.of();
    }

    /** Reads byte by byte so that a huge line is thrown away as it arrives, instead of filling the memory. */
    public List<LogEvent> readAll(InputStream input) throws IOException {
        var events = new ArrayList<LogEvent>();
        var line = new ByteArrayOutputStream();
        try (var bytes = new BufferedInputStream(input, 1 << 16)) {
            int b;
            do {
                b = bytes.read();
                if (b != '\n' && b != -1) {
                    if (line.size() <= LONGEST_LINE) {
                        line.write(b);
                    }
                    continue;
                }
                if (line.size() <= LONGEST_LINE) {
                    events.addAll(readLine(line.toString(StandardCharsets.UTF_8)));
                }
                line.reset();
                if (events.size() > MOST_EVENTS) {
                    throw new IOException("This log has more than 500,000 events. Split it into smaller files.");
                }
            } while (b != -1);
        }
        return events;
    }
}
