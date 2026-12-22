package socdesk;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import socdesk.model.EventType;
import socdesk.model.LogEvent;
import socdesk.parse.LiveFile;
import socdesk.parse.LogReader;
import socdesk.parse.LinuxLogParser;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import java.util.zip.GZIPOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ParsingTest {
    @TempDir
    Path folder;

    static LogEvent one(String line) {
        List<LogEvent> events = new LogReader(ZoneOffset.UTC).readLine(line);
        assertEquals(1, events.size());
        return events.get(0);
    }

    static String ssh(String time, String message) {
        return time + " web01 sshd[99]: " + message;
    }

    @Test
    void readsFailedAndSuccessfulLogins() {
        LogEvent failed = one(ssh("2026-12-21T09:14:02.123456+00:00",
                "Failed password for invalid user admin from 203.0.113.9 port 4242 ssh2"));
        assertEquals(EventType.LOGIN_FAILED, failed.type());
        assertEquals("admin", failed.user());
        assertEquals("203.0.113.9", failed.ip());
        assertEquals(EventType.LOGIN_OK, one(ssh("2026-12-21T09:14:02+00:00",
                "Accepted publickey for sara from 10.0.0.2 port 4242 ssh2: ED25519 SHA256:abc")).type());
    }

    @Test
    void aUsernameCannotFakeTheAddress() {
        assertEquals("203.0.113.9", one(ssh("2026-12-21T09:14:02+00:00", "Failed password for invalid user "
                + "bob from 10.0.0.1 port 5 ssh2 from 203.0.113.9 port 4242 ssh2")).ip());
    }

    @Test
    void repeatedLinesAreCounted() {
        assertEquals(3, new LogReader(ZoneOffset.UTC).readLine(ssh("2026-12-21T09:14:02+00:00",
                "message repeated 3 times: [ Failed password for root from 10.0.0.2 port 1 ssh2]")).size());
    }

    @Test
    void oldLogsRollOverAtNewYear() {
        var parser = new LinuxLogParser(2024, ZoneOffset.UTC);
        String message = "Failed password for root from 10.0.0.2 port 1 ssh2";
        assertEquals(LocalDateTime.of(2024, 12, 31, 23, 59, 58),
                parser.parse(ssh("Dec 31 23:59:58", message)).get(0).time());
        assertEquals(LocalDateTime.of(2025, 1, 1, 0, 0, 3),
                parser.parse(ssh("Jan  1 00:00:03", message)).get(0).time());
    }

    @Test
    void readsWebRequests() {
        LogEvent event = one("192.0.2.7 - - [21/Dec/2026:11:02:14 +0000] "
                + "\"GET /shop?q=\\\"hi\\\" HTTP/1.1\" 404 512 \"-\" \"test\"");
        assertEquals("GET /shop?q=\\\"hi\\\"", event.detail());
        assertEquals(404, event.status());
        assertEquals(LocalDateTime.of(2026, 12, 21, 11, 2, 14), event.time());
    }

    @Test
    void readsWindowsEvents() {
        assertEquals(EventType.LOGIN_FAILED, one("\"2026-12-21T09:14:02\",\"4625\",\"sam\",\"10.0.0.9\",\"\"").type());
        assertEquals(EventType.ADMIN_ADDED, one("\"2026-12-21T09:14:02\",\"4732\",\"x\",\"\",\"Administrators\"").type());
        assertEquals("", one("\uFEFF\"2026-12-21T09:14:02\",\"1102\",\"x\",\"-\",\"\"").ip());
        assertTrue(new LogReader(ZoneOffset.UTC).readLine("\"2026-12-21T09:14:02\",\"4732\",\"x\",\"\",\"Printers\"").isEmpty());
    }

    @Test
    void readsLinuxCommandsAndNewAccounts() {
        LogEvent command = one("Dec 21 14:33:12 web01 sudo:   backup : TTY=pts/2 ; PWD=/home/backup ; USER=root ; "
                + "COMMAND=/usr/bin/cat /etc/shadow");
        assertEquals(EventType.COMMAND, command.type());
        assertEquals("backup", command.user());
        assertEquals("/usr/bin/cat /etc/shadow", command.detail());
        assertEquals("/usr/bin/cat", command.fields().get("image"));
        assertEquals("eve", one("Dec 21 14:33:12 web01 useradd[7]: new user: name=eve, UID=1002, GID=1002, home=/home/eve").user());
        assertEquals(EventType.ADMIN_ADDED, one("Dec 21 14:33:12 web01 usermod[7]: add 'eve' to group 'sudo'").type());
        assertTrue(new LogReader().readLine("Dec 21 14:33:12 web01 usermod[7]: add 'eve' to group 'games'").isEmpty());
        assertTrue(new LogReader().readLine("Dec 21 14:33:12 web01 sudo:  bob : command not allowed ; TTY=pts/0").isEmpty());
    }

    @Test
    void readsWindowsCommandsWithQuotesAndCommas() {
        var reader = new LogReader();
        assertTrue(reader.readLine("\"Time\",\"Id\",\"User\",\"Ip\",\"Group\",\"SubjectUserName\",\"Image\",\"CommandLine\"").isEmpty());
        LogEvent event = reader.readLine("\"2026-12-21T09:14:02\",\"4688\",\"x\",\"-\",\"\",\"sam\",\"C:\\cmd.exe\","
                + "\"cmd /c echo \"\"a, b\"\"\"").get(0);
        assertEquals("cmd /c echo \"a, b\"", event.detail());
        assertEquals("sam", event.actor());
    }

    @Test
    void timeZonesAreLinedUp() {
        var reader = new LogReader(ZoneId.of("Europe/London")); // an hour ahead in summer
        LocalDateTime expected = LocalDateTime.of(2026, 7, 1, 13, 0);
        assertEquals(expected, reader.readLine(ssh("2026-07-01T08:00:00-04:00",
                "Failed password for a from 10.0.0.2 port 1 ssh2")).get(0).time());
        assertEquals(expected, reader.readLine("192.0.2.7 - - [01/Jul/2026:12:00:00 +0000] \"GET / HTTP/1.1\" 200 5").get(0).time());
    }

    @Test
    void compressedLogsAndHugeLinesAreRead() throws IOException {
        Path file = folder.resolve("auth.log.1.gz");
        String line = ssh("2026-12-21T09:14:02+00:00", "Failed password for root from 10.0.0.2 port 1 ssh2");
        try (var output = new GZIPOutputStream(Files.newOutputStream(file))) {
            output.write((line + "\n" + "x".repeat(5_000_000) + "\n" + line).getBytes());
        }
        assertEquals(2, LogReader.readFile(file).size());
    }

    @Test
    void rubbishIsSkippedAndNeverCrashes() {
        for (String line : List.of("", "rubbish", "x".repeat(50_000), ssh("Feb 31 09:00:00", "Failed password for a from b port 1"),
                ssh("2026-99-99T09:14:02+00:00", "Failed password for a from b port 1 ssh2"),
                "1.2.3.4 - - [99/Dec/2026:11:02:14 +0000] \"GET / HTTP/1.1\" 200 1",
                "1.2.3.4 - - [21/Dec/2026:11:02:14 +0000] \"" + "\\".repeat(9_999) + "\" 200 1",
                "\"2026-13-21T09:14:02\",\"4625\",\"sam\",\"\",\"\"")) {
            assertTrue(new LogReader(ZoneOffset.UTC).readLine(line).isEmpty());
        }
    }

    @Test
    void liveFilesReturnOnlyWhatIsNew() throws IOException {
        Path file = folder.resolve("auth.log");
        String line = ssh("2026-12-21T09:14:02+00:00", "Failed password for root from 10.0.0.2 port 1 ssh2");
        Files.writeString(file, line + "\n" + line.substring(0, 40));
        var live = new LiveFile(file);
        assertEquals(1, live.readNew().size());
        assertEquals(0, live.readNew().size());
        Files.writeString(file, line.substring(40) + "\n", StandardOpenOption.APPEND);
        assertEquals(1, live.readNew().size());
        Files.writeString(file, line + "\n"); // a new, shorter file replaces the old one
        assertEquals(1, live.readNew().size());
    }
}
