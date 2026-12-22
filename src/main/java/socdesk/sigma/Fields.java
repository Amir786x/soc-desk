package socdesk.sigma;

import socdesk.model.EventType;
import socdesk.model.LogEvent;

import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.function.Predicate;

/** Connects the names used in Sigma rules to the events soc-desk has. */
final class Fields {
    /** Fields that parsers put in LogEvent.fields(). */
    static final Set<String> EXTRA = Set.of("eventid", "provider_name", "commandline", "image", "originalfilename", "parentimage",
            "parentcommandline", "currentdirectory", "integritylevel", "company", "description", "product", "hashes",
            "subjectusername", "servicename", "imagepath", "taskname", "taskcontent", "logontype", "workstationname",
            "authenticationpackagename", "cs-user-agent", "cs-referer", "cs-method", "cs-uri-query", "cs-uri-stem");

    private static final Map<String, Function<LogEvent, String>> SHARED = Map.of(
            "user", LogEvent::user,
            "targetusername", LogEvent::user,
            "servicefilename", event -> event.fields().get("imagepath"),
            "c-ip", LogEvent::ip,
            "ipaddress", LogEvent::ip,
            "sc-status", event -> event.status() == 0 ? null : String.valueOf(event.status()));

    private Fields() {
    }

    static Function<LogEvent, String> find(String name) throws RuleProblem {
        String key = name.toLowerCase(Locale.ROOT);
        if (SHARED.containsKey(key)) {
            return SHARED.get(key);
        }
        if (EXTRA.contains(key)) {
            return event -> event.fields().get(key);
        }
        throw new RuleProblem("it needs the field \"" + name + "\", which soc-desk does not read");
    }

    /** Works out which events a rule is about, from its "logsource" part. */
    static Predicate<LogEvent> source(Map<?, ?> logsource) throws RuleProblem {
        String product = text(logsource, "product");
        String category = text(logsource, "category");
        String service = text(logsource, "service");
        if (category.equals("webserver")) {
            return event -> event.type() == EventType.WEB_REQUEST;
        }
        if (category.equals("process_creation") && (product.equals("windows") || product.equals("linux"))) {
            String source = product.equals("windows") ? "Windows" : "Linux";
            return event -> event.type() == EventType.COMMAND && event.source().equals(source);
        }
        if (product.equals("windows") && category.isEmpty() && (service.equals("security") || service.equals("system"))) {
            return event -> event.source().equals("Windows");
        }
        if (product.equals("linux") && category.isEmpty() && (service.equals("sshd") || service.equals("auth"))) {
            return event -> event.source().equals("SSH") || event.source().equals("Linux");
        }
        throw new RuleProblem("it is for a kind of log that soc-desk does not read ("
                + String.join(" ", product, category, service).strip().replaceAll("\\s+", " ") + ")");
    }

    private static String text(Map<?, ?> values, String name) {
        Object value = values.get(name);
        return value == null ? "" : value.toString().toLowerCase(Locale.ROOT);
    }
}
