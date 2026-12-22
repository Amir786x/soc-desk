package socdesk.sigma;

import socdesk.model.LogEvent;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.Predicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Reads the condition line of a Sigma rule, such as "selection and not 1 of filter_*".
 * Each method handles one level: "or" is the loosest, then "and", then "not", then names and brackets.
 */
final class Condition {
    private static final Pattern WORD = Pattern.compile("[()]|[^\\s()]+");
    private final Map<String, Predicate<LogEvent>> searches;
    private final List<String> words = new ArrayList<>();
    private int next;

    private Condition(String text, Map<String, Predicate<LogEvent>> searches) {
        this.searches = searches;
        Matcher matcher = WORD.matcher(text);
        while (matcher.find()) {
            words.add(matcher.group());
        }
    }

    static Predicate<LogEvent> parse(String text, Map<String, Predicate<LogEvent>> searches) throws RuleProblem {
        var condition = new Condition(text, searches);
        Predicate<LogEvent> result = condition.or();
        if (condition.next < condition.words.size()) {
            throw new RuleProblem("the condition has an unexpected \"" + condition.words.get(condition.next) + "\"");
        }
        return result;
    }

    private Predicate<LogEvent> or() throws RuleProblem {
        Predicate<LogEvent> result = and();
        while (skip("or")) {
            result = result.or(and());
        }
        return result;
    }

    private Predicate<LogEvent> and() throws RuleProblem {
        Predicate<LogEvent> result = not();
        while (skip("and")) {
            result = result.and(not());
        }
        return result;
    }

    private Predicate<LogEvent> not() throws RuleProblem {
        boolean opposite = false;
        while (skip("not")) {
            opposite = !opposite;
        }
        Predicate<LogEvent> result = single();
        return opposite ? result.negate() : result;
    }

    private Predicate<LogEvent> single() throws RuleProblem {
        if (skip("(")) {
            Predicate<LogEvent> inside = or();
            if (!skip(")")) {
                throw new RuleProblem("the condition is missing a closing bracket");
            }
            return inside;
        }
        if (next >= words.size()) {
            throw new RuleProblem("the condition stops too early");
        }
        String word = words.get(next++);
        boolean any = word.equals("1") || word.equalsIgnoreCase("any");
        if ((any || word.equalsIgnoreCase("all")) && skip("of")) {
            return group(any);
        }
        Predicate<LogEvent> search = searches.get(word);
        if (search == null) {
            throw new RuleProblem("the condition uses \"" + word + "\", which the rule does not define");
        }
        return search;
    }

    /** Handles "1 of selection_*" and "all of them". Names starting with _ are left out of "them". */
    private Predicate<LogEvent> group(boolean any) throws RuleProblem {
        String name = next < words.size() ? words.get(next++) : "";
        Pattern wanted = Pattern.compile(name.equalsIgnoreCase("them") ? "[^_].*"
                : Pattern.quote(name).replace("*", "\\E.*\\Q"));
        List<Predicate<LogEvent>> chosen = searches.entrySet().stream()
                .filter(entry -> wanted.matcher(entry.getKey()).matches()).map(Map.Entry::getValue).toList();
        if (chosen.isEmpty()) {
            throw new RuleProblem("the condition uses \"" + name + "\", which matches nothing in the rule");
        }
        return any ? event -> chosen.stream().anyMatch(search -> search.test(event))
                : event -> chosen.stream().allMatch(search -> search.test(event));
    }

    private boolean skip(String word) {
        if (next < words.size() && words.get(next).toLowerCase(Locale.ROOT).equals(word)) {
            next++;
            return true;
        }
        return false;
    }
}
