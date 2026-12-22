package socdesk.report;

import socdesk.model.Alert;
import socdesk.model.Incident;
import socdesk.model.LogEvent;
import socdesk.model.Severity;
import socdesk.model.Tactic;
import socdesk.model.Triage;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Collectors;

/** Writes an incident report that opens in any browser and prints cleanly. */
public final class HtmlReport {
    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("d MMM yyyy HH:mm:ss", Locale.UK);
    private static final int MOST_EVIDENCE = 10;
    private static final String STYLE = """
            body{max-width:860px;margin:40px auto;padding:0 20px;color:#1d2421;font:16px/1.55 "Segoe UI",system-ui,sans-serif}
            h1{margin:0;font-size:28px}h2{margin:36px 0 10px;font-size:20px}h3{margin:0 0 4px;font-size:18px}
            .soft{color:#59645f}article{border-top:1px solid #d5dad6;padding:20px 0;break-inside:avoid}
            p{margin:6px 0;overflow-wrap:anywhere}.Critical,.High{color:#a3182b}.Medium{color:#8a4b06}.Low{color:#1b6440}
            table{width:100%;border-collapse:collapse;margin-top:10px;font-size:14px}
            th,td{text-align:left;vertical-align:top;padding:6px 12px 6px 0;border-bottom:1px solid #e6eae7;overflow-wrap:anywhere}
            th{color:#59645f;white-space:nowrap}td:first-child{white-space:nowrap}.note{background:#f1f4f2;padding:10px 14px;white-space:pre-wrap}
            """;

    private HtmlReport() {
    }

    public static String write(List<LogEvent> events, List<Incident> incidents, Map<String, Triage> triage,
                               LocalDateTime now) {
        List<Alert> alerts = incidents.stream().flatMap(incident -> incident.alerts().stream()).toList();
        var page = new StringBuilder("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">")
                .append("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">")
                .append("<title>Incident report</title><style>").append(STYLE).append("</style></head><body>")
                .append("<h1>Incident report</h1><p class=\"soft\">Made by soc-desk on ").append(TIME.format(now))
                .append("</p><h2>Summary</h2><p>").append(String.format(Locale.UK, "%,d", events.size()))
                .append(" events checked. ").append(incidents.size())
                .append(incidents.size() == 1 ? " incident" : " incidents").append(" made up of ").append(alerts.size())
                .append(alerts.size() == 1 ? " alert: " : " alerts: ");
        for (int i = Severity.values().length - 1; i >= 0; i--) {
            Severity severity = Severity.values()[i];
            page.append(alerts.stream().filter(a -> a.severity() == severity).count()).append(' ')
                    .append(severity.toString().toLowerCase(Locale.ROOT)).append(i > 0 ? ", " : ".</p>");
        }
        page.append("<table><tr><th>Severity</th><th>Incident</th><th>Began</th><th>Stages reached</th></tr>");
        for (Incident incident : incidents) {
            page.append("<tr><td class=\"").append(incident.severity()).append("\">").append(incident.severity())
                    .append("</td><td>").append(escape(incident.title())).append("</td><td>")
                    .append(TIME.format(incident.first())).append("</td><td>").append(stages(incident)).append("</td></tr>");
        }
        page.append("</table>");
        for (Incident incident : incidents) {
            addIncident(page, incident, triage);
        }
        addAddresses(page, incidents);
        return page.append("</body></html>").toString();
    }

    private static String stages(Incident incident) {
        return incident.stages().stream().map(Tactic::toString).collect(Collectors.joining(", "));
    }

    private static void addIncident(StringBuilder page, Incident incident, Map<String, Triage> triage) {
        page.append("<h2>").append(escape(incident.title())).append("</h2>");
        if (!incident.accounts().isEmpty()) {
            page.append("<p><strong>Accounts involved:</strong> ")
                    .append(escape(String.join(", ", incident.accounts()))).append("</p>");
        }
        if (incident.alerts().size() > 1) {
            page.append("<table><tr><th>Time</th><th>Stage</th><th>What happened</th><th>By or to</th></tr>");
            for (Alert alert : incident.alerts()) {
                page.append("<tr><td>").append(TIME.format(alert.first())).append("</td><td>").append(alert.tactic())
                        .append("</td><td>").append(escape(alert.rule())).append("</td><td>").append(escape(alert.who()))
                        .append("</td></tr>");
            }
            page.append("</table>");
        }
        incident.alerts().forEach(alert -> addAlert(page, alert, triage.getOrDefault(alert.id(), Triage.NONE)));
    }

    /** A list the network team can use for blocking. */
    private static void addAddresses(StringBuilder page, List<Incident> incidents) {
        var seen = new TreeMap<String, String>();
        incidents.forEach(incident -> incident.addresses().forEach(ip -> seen.merge(ip, incident.title(),
                (one, two) -> one.contains(two) ? one : one + "; " + two)));
        if (seen.isEmpty()) {
            return;
        }
        page.append("<h2>Addresses seen in alerts</h2><p class=\"soft\">Check each one before blocking it. "
                + "Some could be your own.</p><table><tr><th>Address</th><th>Incident</th></tr>");
        seen.forEach((ip, title) -> page.append("<tr><td>").append(escape(ip)).append("</td><td>").append(escape(title))
                .append("</td></tr>"));
        page.append("</table>");
    }

    private static void addAlert(StringBuilder page, Alert alert, Triage triage) {
        page.append("<article><h3><span class=\"").append(alert.severity()).append("\">").append(alert.severity())
                .append("</span>: ").append(escape(alert.rule())).append(" (").append(escape(alert.who()))
                .append(")</h3><p class=\"soft\">").append(TIME.format(alert.first()));
        if (!alert.first().equals(alert.last())) {
            page.append(" to ").append(TIME.format(alert.last()));
        }
        page.append(". MITRE ATT&amp;CK ").append(escape(alert.technique())).append("</p><p>")
                .append(escape(alert.summary())).append("</p><p><strong>Do next:</strong> ")
                .append(escape(alert.advice())).append("</p><p><strong>Status:</strong> ")
                .append(triage.status()).append("</p>");
        if (!triage.note().isBlank()) {
            page.append("<p class=\"note\">").append(escape(triage.note())).append("</p>");
        }
        page.append("<table><tr><th>Time</th><th>Event</th><th>Address</th><th>User</th><th>Details</th></tr>");
        for (LogEvent event : alert.evidence().stream().limit(MOST_EVIDENCE).toList()) {
            page.append("<tr><td>").append(TIME.format(event.time())).append("</td><td>").append(event.type())
                    .append("</td><td>").append(escape(event.ip())).append("</td><td>").append(escape(event.user()))
                    .append("</td><td>").append(escape(event.detail()))
                    .append(event.status() > 0 ? " (" + event.status() + ")" : "").append("</td></tr>");
        }
        page.append("</table>");
        if (alert.evidence().size() > MOST_EVIDENCE) {
            page.append("<p class=\"soft\">Showing the first ").append(MOST_EVIDENCE).append(" of ")
                    .append(alert.evidence().size()).append(" events.</p>");
        }
        page.append("</article>");
    }

    /** Attackers choose much of what is in a log, so none of it may act as code in the report. */
    static String escape(String text) {
        return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                .replace("\"", "&quot;").replace("'", "&#39;");
    }
}
