package socdesk.parse;

import socdesk.model.LogEvent;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.time.Year;
import java.util.ArrayList;
import java.util.List;

/** Reads one log, working out by itself what kind it is. Use a new one for each file. */
public class LogReader {
    public static final int MOST_EVENTS = 500_000;
    private final List<LogParser> parsers =
            List.of(new SshLogParser(Year.now().getValue()), new WebLogParser(), new WindowsLogParser());

    public List<LogEvent> readLine(String line) {
        if (line.length() > 20_000) {
            return List.of(); // no normal log line is this long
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

    public List<LogEvent> readAll(InputStream input) throws IOException {
        var events = new ArrayList<LogEvent>();
        // Characters that are not valid text are replaced instead of stopping the read.
        try (var reader = new BufferedReader(new InputStreamReader(input, StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                events.addAll(readLine(line));
                if (events.size() > MOST_EVENTS) {
                    throw new IOException("This log has more than 500,000 events. Split it into smaller files.");
                }
            }
        }
        return events;
    }
}
