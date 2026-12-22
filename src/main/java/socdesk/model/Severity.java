package socdesk.model;

/** Least serious first, so the built-in order can be used for sorting. */
public enum Severity {
    LOW("Low"), MEDIUM("Medium"), HIGH("High"), CRITICAL("Critical");

    private final String label;

    Severity(String label) {
        this.label = label;
    }

    @Override
    public String toString() {
        return label;
    }
}
