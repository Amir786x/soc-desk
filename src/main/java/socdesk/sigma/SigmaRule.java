package socdesk.sigma;

import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;
import org.yaml.snakeyaml.error.YAMLException;
import socdesk.detect.Bursts;
import socdesk.detect.Rule;
import socdesk.detect.RuleInfo;
import socdesk.model.Alert;
import socdesk.model.LogEvent;
import socdesk.model.Settings;
import socdesk.model.Severity;
import socdesk.model.Tactic;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.stream.Collectors;

/**
 * A detection rule written in Sigma, the format shared by security teams everywhere.
 * See https://sigmahq.io. A rule this app cannot run correctly is refused, never guessed at.
 */
public final class SigmaRule implements Rule {
    private final RuleInfo info;
    private final Tactic tactic;
    private final String advice;
    private final Predicate<LogEvent> matches;

    private SigmaRule(RuleInfo info, Tactic tactic, String advice, Predicate<LogEvent> matches) {
        this.info = info;
        this.tactic = tactic;
        this.advice = advice;
        this.matches = matches;
    }

    public static SigmaRule read(String yaml, RuleInfo.Origin origin) throws RuleProblem {
        Object document;
        try {
            // The safe constructor only makes plain lists and text, so a rule file can never run code.
            document = new Yaml(new SafeConstructor(new LoaderOptions())).load(yaml);
        } catch (YAMLException e) {
            throw new RuleProblem("it is not a valid YAML file");
        }
        Map<?, ?> rule = map(document, "rule");
        String title = text(rule, "title", null);
        Map<?, ?> detection = map(rule.get("detection"), "detection");
        Predicate<LogEvent> source = Fields.source(map(rule.get("logsource"), "logsource"));

        var searches = new LinkedHashMap<String, Predicate<LogEvent>>();
        for (Map.Entry<?, ?> entry : detection.entrySet()) {
            String name = entry.getKey().toString();
            if (name.equals("timeframe")) {
                throw new RuleProblem("it counts events over time, which soc-desk does not support in Sigma rules");
            }
            if (!name.equals("condition")) {
                searches.put(name, search(entry.getValue()));
            }
        }
        if (!(detection.get("condition") instanceof String condition)) {
            throw new RuleProblem("it needs exactly one condition");
        }
        Predicate<LogEvent> matches = source.and(Condition.parse(condition, searches));

        List<String> tags = rule.get("tags") instanceof List<?> list
                ? list.stream().map(String::valueOf).toList() : List.of();
        String technique = tags.stream().filter(tag -> tag.matches("attack\\.t\\d{4}(\\.\\d{3})?"))
                .map(tag -> tag.substring(7).toUpperCase(Locale.ROOT)).collect(Collectors.joining(", "));
        Tactic tactic = tags.stream().map(Tactic::ofTag).filter(t -> t != Tactic.OTHER).findFirst()
                .orElse(Tactic.ofTechnique(technique.split(",")[0]));
        String about = text(rule, "description", "").strip().replaceAll("\\s+", " ");
        var info = new RuleInfo(title, severity(text(rule, "level", "medium")),
                technique.isEmpty() ? "not given" : technique, about, origin);
        return new SigmaRule(info, tactic, text(rule, "advice", advice(rule)), matches);
    }

    private static String advice(Map<?, ?> rule) {
        String check = "Check who did this and whether it was expected.";
        return rule.get("falsepositives") instanceof List<?> list && !list.isEmpty()
                && !list.get(0).toString().toLowerCase(Locale.ROOT).startsWith("un")
                ? check + " It can be harmless: " + list.stream().map(String::valueOf).collect(Collectors.joining("; ")) + "."
                : check;
    }

    private static Severity severity(String level) throws RuleProblem {
        return switch (level.toLowerCase(Locale.ROOT)) {
            case "informational", "low" -> Severity.LOW;
            case "medium" -> Severity.MEDIUM;
            case "high" -> Severity.HIGH;
            case "critical" -> Severity.CRITICAL;
            default -> throw new RuleProblem("its level is \"" + level + "\", which is not a Sigma level");
        };
    }

    /** A map means every line must match. A list means any one item is enough. */
    private static Predicate<LogEvent> search(Object definition) throws RuleProblem {
        if (definition instanceof Map<?, ?> fields && !fields.isEmpty()) {
            Predicate<LogEvent> all = null;
            for (Map.Entry<?, ?> entry : fields.entrySet()) {
                Predicate<LogEvent> one = field(entry.getKey().toString(), entry.getValue());
                all = all == null ? one : all.and(one);
            }
            return all;
        }
        if (definition instanceof List<?> items && !items.isEmpty()) {
            Predicate<LogEvent> any = null;
            for (Object item : items) {
                Predicate<LogEvent> one = item instanceof Map<?, ?> ? search(item) : keyword(item);
                any = any == null ? one : any.or(one);
            }
            return any;
        }
        throw new RuleProblem("part of its detection is empty");
    }

    private static Predicate<LogEvent> keyword(Object word) throws RuleProblem {
        Predicate<String> test = TextMatch.of(word, List.of("contains"));
        return event -> test.test(event.detail());
    }

    private static Predicate<LogEvent> field(String key, Object value) throws RuleProblem {
        List<String> parts = List.of(key.split("\\|"));
        Function<LogEvent, String> read = Fields.find(parts.get(0));
        List<String> modifiers = parts.subList(1, parts.size());
        Collection<?> values = value instanceof List<?> list ? list : Collections.singletonList(value);
        var tests = new ArrayList<Predicate<String>>();
        for (Object item : values) {
            tests.add(TextMatch.of(item, modifiers));
        }
        boolean needAll = modifiers.contains("all");
        return event -> {
            String text = read.apply(event);
            for (Predicate<String> test : tests) {
                if (test.test(text) != needAll) {
                    return !needAll;
                }
            }
            return needAll;
        };
    }

    private static Map<?, ?> map(Object value, String name) throws RuleProblem {
        if (value instanceof Map<?, ?> map) {
            return map;
        }
        throw new RuleProblem("its " + name + " part is missing");
    }

    private static String text(Map<?, ?> rule, String name, String missing) throws RuleProblem {
        Object value = rule.get(name);
        if (value == null && missing == null) {
            throw new RuleProblem("it has no " + name);
        }
        return value == null ? missing : value.toString();
    }

    @Override
    public List<RuleInfo> about() {
        return List.of(info);
    }

    public boolean matches(LogEvent event) {
        return matches.test(event);
    }

    @Override
    public List<Alert> check(List<LogEvent> events, Settings settings) {
        var alerts = new ArrayList<Alert>();
        Bursts.group(events, matches, SigmaRule::who).forEach((who, found) -> {
            for (List<LogEvent> burst : Bursts.find(found, 1, Duration.ofMinutes(settings.windowMinutes()))) {
                String times = burst.size() == 1 ? "" : " Seen " + burst.size() + " times.";
                alerts.add(new Alert(info.name(), info.severity(), who, tactic, info.technique(),
                        info.about() + times, advice, burst));
            }
        });
        return alerts;
    }

    private static String who(LogEvent event) {
        return !event.ip().isEmpty() ? event.ip() : !event.actor().isEmpty() ? event.actor() : event.source();
    }
}
