package socdesk.parse;

import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;
import socdesk.model.EventType;
import socdesk.model.LogEvent;

import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Reads the alerts in Suricata's eve.json, one JSON object per line. Other kinds of eve event are skipped. */
public class SuricataParser implements LogParser {
    // 2026-12-31T04:06:16.123456+0000
    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss[.SSSSSS]Z");
    private final ZoneId zone;

    public SuricataParser(ZoneId zone) {
        this.zone = zone;
    }

    @Override
    public List<LogEvent> parse(String line) {
        // Most of eve.json is flows and DNS, so only alerts are read in full
        if (!line.startsWith("{") || !line.contains("\"event_type\":\"alert\"")) {
            return List.of();
        }
        try {
            Map<String, Object> eve = json(line);
            if (!(eve.get("alert") instanceof Map<?, ?> alert)) {
                return List.of();
            }
            var fields = new HashMap<String, String>();
            fields.put("signature", text(alert.get("signature")));
            fields.put("signature_id", text(alert.get("signature_id")));
            fields.put("severity", text(alert.get("severity")));
            fields.put("category", text(alert.get("category")));
            fields.put("dest_ip", text(eve.get("dest_ip")));
            fields.put("dest_port", text(eve.get("dest_port")));
            fields.put("proto", text(eve.get("proto")));
            fields.put("technique", technique(alert.get("metadata")));
            return List.of(new LogEvent(
                    OffsetDateTime.parse(text(eve.get("timestamp")), TIME).atZoneSameInstant(zone).toLocalDateTime(),
                    "Suricata", EventType.NETWORK_ALERT, text(eve.get("src_ip")), "",
                    fields.get("signature") + " to port " + fields.get("dest_port"), 0, fields));
        } catch (RuntimeException e) { // a broken or cut-off line
            return List.of();
        }
    }

    /** JSON is a kind of YAML, so the YAML library already in the app can read it safely. */
    @SuppressWarnings("unchecked")
    private static Map<String, Object> json(String line) {
        var options = new LoaderOptions();
        options.setMaxAliasesForCollections(0);
        options.setNestingDepthLimit(20);
        Object value = new Yaml(new SafeConstructor(options)).load(line);
        return value instanceof Map<?, ?> map ? (Map<String, Object>) map : Map.of();
    }

    /** Our rules put the technique in their metadata, for example mitre_technique_id T1110. */
    private static String technique(Object metadata) {
        if (metadata instanceof Map<?, ?> map && map.get("mitre_technique_id") instanceof List<?> ids && !ids.isEmpty()) {
            return text(ids.get(0));
        }
        return "";
    }

    private static String text(Object value) {
        return value == null ? "" : value.toString();
    }

}
