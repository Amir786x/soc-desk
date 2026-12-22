package socdesk.parse;

import socdesk.model.LogEvent;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/** Follows a log file as it grows, returning only what is new each time. */
public class LiveFile {
    private static final int MOST_AT_ONCE = 4 * 1024 * 1024;
    private final Path file;
    private final LogReader reader = new LogReader();
    private final ByteArrayOutputStream unfinished = new ByteArrayOutputStream();
    private long position;

    public LiveFile(Path file) {
        this.file = file;
    }

    public List<LogEvent> readNew() throws IOException {
        byte[] bytes;
        try (var input = new RandomAccessFile(file.toFile(), "r")) {
            if (input.length() < position) { // the file was replaced by a new one, so start again
                position = 0;
                unfinished.reset();
            }
            input.seek(position);
            bytes = new byte[(int) Math.min(input.length() - position, MOST_AT_ONCE)];
            input.readFully(bytes);
            position += bytes.length;
        }
        var events = new ArrayList<LogEvent>();
        for (byte b : bytes) {
            if (b == '\n') {
                events.addAll(reader.readLine(unfinished.toString(StandardCharsets.UTF_8)));
                unfinished.reset();
            } else {
                unfinished.write(b); // a half-written line waits here until the rest arrives
            }
        }
        return events;
    }
}
