package socdesk.parse;

import socdesk.model.LogEvent;

import java.util.List;

/** Understands one kind of log. To support another kind, write another one of these. */
public interface LogParser {
    /** Returns the events in a line, or an empty list if this parser does not recognise it. */
    List<LogEvent> parse(String line);
}
