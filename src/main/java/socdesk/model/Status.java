package socdesk.model;

/** How far an analyst has got with an alert. */
public enum Status {
    NEW("New", true),
    INVESTIGATING("Investigating", true),
    REAL_ATTACK("Closed: real attack", false),
    FALSE_ALARM("Closed: false alarm", false);

    private final String label;
    private final boolean open;

    Status(String label, boolean open) {
        this.label = label;
        this.open = open;
    }

    public boolean isOpen() {
        return open;
    }

    @Override
    public String toString() {
        return label;
    }
}
