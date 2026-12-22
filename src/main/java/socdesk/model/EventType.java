package socdesk.model;

public enum EventType {
    LOGIN_FAILED("Failed login"),
    LOGIN_OK("Login"),
    WEB_REQUEST("Web request"),
    COMMAND("Command run"),
    ACCOUNT_CREATED("Account created"),
    ADMIN_ADDED("Added to administrators"),
    ACCOUNT_LOCKED("Account locked out"),
    SERVICE_ADDED("Service installed"),
    TASK_ADDED("Scheduled task created"),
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
