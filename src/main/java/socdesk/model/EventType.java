package socdesk.model;

public enum EventType {
    LOGIN_FAILED("Failed login"),
    LOGIN_OK("Login"),
    WEB_REQUEST("Web request"),
    ACCOUNT_CREATED("Account created"),
    ADMIN_ADDED("Added to administrators"),
    LOG_CLEARED("Security log cleared");

    private final String label;

    EventType(String label) {
        this.label = label;
    }

    @Override
    public String toString() {
        return label;
    }
}
