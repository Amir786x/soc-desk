package socdesk.detect;

import socdesk.model.Severity;

/** What the Rules screen says about one kind of alert. */
public record RuleInfo(String name, Severity severity, String technique, String about, Origin origin) {
    public enum Origin {
        BUILT_IN("Built in"), BUNDLED("Sigma, built in"), YOURS("Sigma, yours");

        private final String label;

        Origin(String label) {
            this.label = label;
        }

        @Override
        public String toString() {
            return label;
        }
    }

    static RuleInfo builtIn(String name, Severity severity, String technique, String about) {
        return new RuleInfo(name, severity, technique, about, Origin.BUILT_IN);
    }
}
