package socdesk.sigma;

import java.math.BigInteger;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.List;
import java.util.Locale;
import java.util.function.Predicate;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/** Turns one value from a Sigma rule, with its "|contains" style endings, into a test on text. */
final class TextMatch {
    private TextMatch() {
    }

    static Predicate<String> of(Object value, List<String> modifiers) throws RuleProblem {
        if (value == null) {
            return text -> text == null || text.isEmpty();
        }
        String wanted = value.toString();
        boolean exactCase = modifiers.contains("cased");
        Predicate<String> test = null;
        String before = "";
        String after = "";
        for (String modifier : modifiers) {
            switch (modifier) {
                case "all", "cased", "i", "m", "s" -> { }
                case "contains" -> before = after = "*";
                case "startswith" -> after = "*";
                case "endswith" -> before = "*";
                case "windash" -> { }
                case "re" -> test = regex(wanted, modifiers);
                case "cidr" -> test = network(wanted);
                case "gt", "gte", "lt", "lte" -> test = number(wanted, modifier);
                default -> throw new RuleProblem("it uses \"|" + modifier + "\", which soc-desk does not support");
            }
        }
        if (test == null) {
            test = wildcard(before, wanted, after, exactCase);
            if (modifiers.contains("windash")) { // Windows accepts /a and -a as the same option
                Predicate<String> other = wildcard(before, swapDash(wanted), after, exactCase);
                test = test.or(other);
            }
        }
        Predicate<String> chosen = test;
        return text -> text != null && chosen.test(text);
    }

    private static String swapDash(String text) {
        return text.replaceFirst("(^|\\s)-", "$1/").equals(text)
                ? text.replaceFirst("(^|\\s)/", "$1-") : text.replaceFirst("(^|\\s)-", "$1/");
    }

    /** In Sigma, * means anything and ? means any one character, unless a \ comes first. */
    private static Predicate<String> wildcard(String before, String wanted, String after, boolean exactCase) {
        var plain = new StringBuilder();
        var pattern = new StringBuilder(before.isEmpty() ? "" : ".*");
        boolean special = false;
        for (int i = 0; i < wanted.length(); i++) {
            char c = wanted.charAt(i);
            if (c == '\\' && i + 1 < wanted.length() && "*?\\".indexOf(wanted.charAt(i + 1)) >= 0) {
                c = wanted.charAt(++i);
            } else if (c == '*' || c == '?') {
                special = true;
                pattern.append(c == '*' ? ".*" : ".");
                continue;
            }
            plain.append(c);
            pattern.append(Pattern.quote(String.valueOf(c)));
        }
        if (special) {
            Pattern compiled = Pattern.compile(pattern + (after.isEmpty() ? "" : ".*"),
                    Pattern.DOTALL | (exactCase ? 0 : Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE));
            return text -> compiled.matcher(text).matches();
        }
        // Most values have no wildcards, and plain text checks are much faster than patterns.
        String find = exactCase ? plain.toString() : plain.toString().toLowerCase(Locale.ROOT);
        return text -> {
            String in = exactCase ? text : text.toLowerCase(Locale.ROOT);
            return !before.isEmpty() && !after.isEmpty() ? in.contains(find)
                    : !before.isEmpty() ? in.endsWith(find)
                    : !after.isEmpty() ? in.startsWith(find) : in.equals(find);
        };
    }

    private static Predicate<String> regex(String wanted, List<String> modifiers) throws RuleProblem {
        try {
            Pattern pattern = Pattern.compile(wanted, (modifiers.contains("i") ? Pattern.CASE_INSENSITIVE : 0)
                    | (modifiers.contains("m") ? Pattern.MULTILINE : 0) | (modifiers.contains("s") ? Pattern.DOTALL : 0));
            return text -> pattern.matcher(text).find();
        } catch (PatternSyntaxException e) {
            throw new RuleProblem("it has a broken pattern: " + wanted);
        }
    }

    private static Predicate<String> number(String wanted, String modifier) throws RuleProblem {
        double limit;
        try {
            limit = Double.parseDouble(wanted);
        } catch (NumberFormatException e) {
            throw new RuleProblem("\"" + wanted + "\" should be a number");
        }
        return text -> {
            double value;
            try {
                value = Double.parseDouble(text);
            } catch (NumberFormatException e) {
                return false;
            }
            return switch (modifier) {
                case "gt" -> value > limit;
                case "gte" -> value >= limit;
                case "lt" -> value < limit;
                default -> value <= limit;
            };
        };
    }

    /** Checks whether an address is inside a network such as 10.0.0.0/8. */
    private static Predicate<String> network(String wanted) throws RuleProblem {
        String[] parts = wanted.split("/");
        byte[] base = address(parts[0]);
        int size;
        try {
            size = parts.length == 2 ? Integer.parseInt(parts[1]) : -1;
        } catch (NumberFormatException e) {
            size = -1;
        }
        if (base == null || size < 0 || size > base.length * 8) {
            throw new RuleProblem("\"" + wanted + "\" is not a network");
        }
        int ignore = base.length * 8 - size;
        BigInteger network = new BigInteger(1, base).shiftRight(ignore);
        return text -> {
            byte[] bytes = address(text);
            return bytes != null && bytes.length == base.length
                    && new BigInteger(1, bytes).shiftRight(ignore).equals(network);
        };
    }

    /** Returns null for anything but a written-out address, so a name in a log is never looked up online. */
    private static byte[] address(String text) {
        if (!text.matches("[0-9.]{7,15}|[0-9a-fA-F:.]*:[0-9a-fA-F:.]*")) {
            return null;
        }
        try {
            return InetAddress.getByName(text).getAddress();
        } catch (UnknownHostException e) {
            return null;
        }
    }
}
