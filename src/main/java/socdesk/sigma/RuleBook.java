package socdesk.sigma;

import socdesk.detect.DetectionEngine;
import socdesk.detect.RuleInfo;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Every Sigma rule in use: the ones that come with the app, then the analyst's own.
 *
 * @param problems one line for each file that could not be used, saying why
 */
public record RuleBook(List<SigmaRule> rules, List<String> problems) {
    private static final int BIGGEST = 1024 * 1024;

    /** @param folder where the analyst keeps their own rules; it does not have to exist */
    public static RuleBook load(Path folder) throws IOException {
        var rules = new ArrayList<SigmaRule>();
        var problems = new ArrayList<String>();
        var names = new HashSet<String>();
        new DetectionEngine(List.of()).about().forEach(info -> names.add(info.name()));
        for (String file : resource("index.txt").lines().toList()) {
            add(file, resource(file), RuleInfo.Origin.BUNDLED, rules, problems, names);
        }
        if (Files.isDirectory(folder)) {
            List<Path> files;
            try (var walk = Files.walk(folder)) {
                files = walk.filter(Files::isRegularFile).filter(file -> file.toString().toLowerCase(Locale.ROOT)
                        .matches(".*\\.ya?ml")).sorted().toList();
            }
            for (Path file : files) {
                String name = folder.relativize(file).toString();
                if (Files.size(file) > BIGGEST) {
                    problems.add(name + ": it is too big to be a rule.");
                } else {
                    String text = new String(Files.readAllBytes(file), StandardCharsets.UTF_8);
                    add(name, text, RuleInfo.Origin.YOURS, rules, problems, names);
                }
            }
        }
        return new RuleBook(List.copyOf(rules), List.copyOf(problems));
    }

    private static void add(String file, String text, RuleInfo.Origin origin, List<SigmaRule> rules,
                            List<String> problems, Set<String> names) {
        try {
            SigmaRule rule = SigmaRule.read(text, origin);
            if (names.add(rule.about().get(0).name())) {
                rules.add(rule);
            } else {
                problems.add(file + ": another rule already has this title.");
            }
        } catch (RuleProblem e) {
            problems.add(file + ": " + e.getMessage() + ".");
        }
    }

    private static String resource(String name) throws IOException {
        try (InputStream input = RuleBook.class.getResourceAsStream("/rules/" + name)) {
            if (input == null) {
                throw new IOException("The rule file " + name + " is missing.");
            }
            return new String(input.readAllBytes(), StandardCharsets.UTF_8);
        }
    }
}
