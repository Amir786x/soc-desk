package socdesk;

import org.junit.jupiter.api.Test;
import socdesk.detect.DetectionEngine;
import socdesk.detect.IncidentBuilder;
import socdesk.model.Alert;
import socdesk.model.EventType;
import socdesk.model.LogEvent;
import socdesk.model.Settings;
import socdesk.model.Severity;
import socdesk.model.Tactic;
import socdesk.parse.LogReader;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Suricata's eve.json and the Linux audit log, using lines in the format my lab server wrote on 31 December 2026. */
class ServerLogTest {
    private static final String SSH_ALERT = "{\"timestamp\":\"2026-12-31T04:05:05.589809+0000\",\"flow_id\":1,"
            + "\"in_iface\":\"veth-lab\",\"event_type\":\"alert\",\"src_ip\":\"192.168.56.20\",\"src_port\":40000,"
            + "\"dest_ip\":\"192.168.56.10\",\"dest_port\":22,\"proto\":\"TCP\",\"alert\":{\"action\":\"allowed\","
            + "\"gid\":1,\"signature_id\":1000001,\"rev\":1,\"signature\":\"LAB SSH brute force\","
            + "\"category\":\"Attempted Administrator Privilege Gain\",\"severity\":1,"
            + "\"metadata\":{\"mitre_technique_id\":[\"T1110\"]}}}";
    private static final String SCAN_ALERT = SSH_ALERT.replace("04:05:05", "04:04:47").replace("\"dest_port\":22",
            "\"dest_port\":3334").replace("1000001", "1000002").replace("LAB SSH brute force", "LAB port scan")
            .replace("\"severity\":1", "\"severity\":2").replace("T1110", "T1046");

    private static final char NAMES = '\u001d'; // auditd puts readable names after this
    private static final String USERADD = "type=SYSCALL msg=audit(1798689914.886:321): arch=c000003e syscall=59 "
            + "success=yes exit=0 items=2 ppid=1 pid=2 auid=1000 uid=0 gid=0 euid=0 tty=tty1 ses=1 comm=\"useradd\" "
            + "exe=\"/usr/sbin/useradd\" subj=unconfined key=\"user_creation\"" + NAMES + "ARCH=x86_64 "
            + "SYSCALL=execve AUID=\"amir\" UID=\"root\"\n"
            + "type=EXECVE msg=audit(1798689914.886:321): argc=5 a0=\"useradd\" a1=\"-m\" a2=\"-c\" a3=\"backdoor\" "
            + "a4=\"hacker_backdoor\"\n";
    private static final String TO_SUDO = "type=SYSCALL msg=audit(1798689914.950:330): arch=c000003e syscall=59 "
            + "success=yes exit=0 auid=1000 uid=0 comm=\"usermod\" exe=\"/usr/sbin/usermod\" key=\"user_change\""
            + NAMES + "AUID=\"amir\" UID=\"root\"\n"
            + "type=EXECVE msg=audit(1798689914.950:330): argc=4 a0=\"usermod\" a1=\"-aG\" a2=\"sudo\" "
            + "a3=\"hacker_backdoor\"\n";
    private static final String SUDOERS = "type=SYSCALL msg=audit(1798689915.010:340): arch=c000003e syscall=257 "
            + "success=yes exit=3 auid=1000 uid=0 comm=\"bash\" exe=\"/usr/bin/bash\" key=\"sudo_change\""
            + NAMES + "AUID=\"amir\" UID=\"root\"\n";

    static List<LogEvent> read(String text) throws IOException {
        return new LogReader(ZoneOffset.UTC).readAll(new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8)));
    }

    static List<Alert> alerts(String text) throws IOException {
        return new DetectionEngine(List.of()).analyse(read(text), Settings.STANDARD);
    }

    @Test
    void readsSuricataAlerts() throws IOException {
        LogEvent event = read(SSH_ALERT).get(0);
        assertEquals(EventType.NETWORK_ALERT, event.type());
        assertEquals("192.168.56.20", event.ip());
        assertEquals(LocalDateTime.of(2026, 12, 31, 4, 5, 5, 589_809_000), event.time());
        assertEquals("1000001", event.fields().get("signature_id"));
        assertEquals("T1110", event.fields().get("technique"));
    }

    @Test
    void skipsOtherEveEventsAndBrokenLines() throws IOException {
        assertTrue(read("{\"timestamp\":\"2026-12-31T04:04:40.000001+0000\",\"event_type\":\"flow\"}\n"
                + "{\"timestamp\":\"2026-12-31T04:0\n{\"event_type\":\"alert\",\"alert\":[1,2]}\n").isEmpty());
    }

    @Test
    void suricataAlertsBecomeOneIncidentPerAttacker() throws IOException {
        List<Alert> alerts = alerts(SCAN_ALERT + "\n" + SSH_ALERT + "\n" + SSH_ALERT);
        assertEquals(2, alerts.size());
        Alert ssh = alerts.get(0);
        assertEquals("LAB SSH brute force", ssh.rule());
        assertEquals(Severity.HIGH, ssh.severity());
        assertEquals(Tactic.CREDENTIAL_ACCESS, ssh.tactic());
        assertEquals(2, ssh.evidence().size());
        assertEquals(Tactic.DISCOVERY, alerts.get(1).tactic());
        assertEquals(1, IncidentBuilder.build(alerts).size());
    }

    @Test
    void joinsTheCommandToTheAuditRecord() throws IOException {
        LogEvent event = read(USERADD).get(0);
        assertEquals(EventType.ACCOUNT_CREATED, event.type());
        assertEquals("hacker_backdoor", event.user());
        assertEquals("amir", event.actor()); // root ran it, but amir is the person who logged in
        assertEquals("useradd -m -c backdoor hacker_backdoor", event.fields().get("commandline"));
        assertEquals(LocalDateTime.of(2026, 12, 31, 4, 5, 14), event.time());
    }

    @Test
    void findsABackdoorAccountGivenAdminRights() throws IOException {
        List<String> rules = alerts(USERADD + TO_SUDO + SUDOERS).stream().map(Alert::rule).toList();
        assertTrue(rules.contains("New account"), rules::toString);
        assertTrue(rules.contains("New administrator"), rules::toString);
        assertTrue(rules.contains("Admin rules changed"), rules::toString);
    }

    @Test
    void ignoresServicesAndFailedActions() throws IOException {
        String service = SUDOERS.replace("auid=1000", "auid=4294967295").replace("AUID=\"amir\"", "AUID=\"unset\"")
                .replace("key=\"sudo_change\"", "key=\"log_tampering\"").replace("exe=\"/usr/bin/bash\"", "exe=\"/usr/bin/dpkg\"");
        String failed = SUDOERS.replace("success=yes", "success=no");
        String unwatched = SUDOERS.replace("key=\"sudo_change\"", "key=(null)");
        assertEquals(List.of(), alerts(service + failed + unwatched));
    }

    @Test
    void repeatedChangesBecomeOneAlert() throws IOException {
        String write = SUDOERS.replace("key=\"sudo_change\"", "key=\"fim_critical\"");
        List<Alert> alerts = alerts(write + write.replace(":340)", ":341)") + write.replace(":340)", ":342)"));
        assertEquals(1, alerts.size());
        assertEquals(3, alerts.get(0).evidence().size());
        assertTrue(alerts.get(0).summary().endsWith("(3 changes)."), alerts.get(0).summary());
    }

    @Test
    void anUnfinishedCommandCannotFillTheMemory() throws IOException {
        var text = new StringBuilder();
        for (int i = 0; i < 10_000; i++) {
            text.append(USERADD.lines().findFirst().orElseThrow().replace(":321)", ":" + i + ")")).append('\n');
        }
        assertEquals(List.of(), read(text.toString())); // no EXECVE lines, so no events and no crash
    }
}
