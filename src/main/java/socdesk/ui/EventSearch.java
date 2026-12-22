package socdesk.ui;

import socdesk.model.LogEvent;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.function.Predicate;

/**
 * Understands what is typed in the search box. Every word must match. "user:root" looks only at the
 * user, and "-failed" means the word must not be there.
 */
final class EventSearch {
    private EventSearch() {
    }

    static Predicate<LogEvent> parse(String text) {
        List<Predicate<LogEvent>> tests = new ArrayList<>();
        for (String word : text.toLowerCase(Locale.ROOT).strip().split("\\s+")) {
            boolean not = word.length() > 1 && word.startsWith("-");
            Predicate<LogEvent> test = word(not ? word.substring(1) : word);
            tests.add(not ? test.negate() : test);
        }
        return event -> tests.stream().allMatch(test -> test.test(event));
    }

    private static Predicate<LogEvent> word(String word) {
        int colon = word.indexOf(':');
        String wanted = word.substring(colon + 1);
        return switch (colon < 0 ? "" : word.substring(0, colon)) {
            case "ip" -> event -> event.ip().toLowerCase(Locale.ROOT).startsWith(wanted);
            case "user" -> event -> event.user().toLowerCase(Locale.ROOT).contains(wanted);
            case "source" -> event -> event.source().toLowerCase(Locale.ROOT).startsWith(wanted);
            case "type" -> event -> event.type().toString().toLowerCase(Locale.ROOT).contains(wanted);
            case "status" -> event -> String.valueOf(event.status()).startsWith(wanted);
            default -> event -> everything(event).contains(word);
        };
    }

    private static String everything(LogEvent event) {
        return (event.source() + " " + event.type() + " " + event.ip() + " " + event.user() + " " + event.detail() + " "
                + event.status() + " " + event.time() + " " + event.fields().getOrDefault("cs-user-agent", ""))
                .toLowerCase(Locale.ROOT);
    }
}
