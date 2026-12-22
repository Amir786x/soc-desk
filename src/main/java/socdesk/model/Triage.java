package socdesk.model;

/** An analyst's decision and notes about one alert. */
public record Triage(Status status, String note) {
    public static final Triage NONE = new Triage(Status.NEW, "");
}
