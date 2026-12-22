package socdesk.ui;

import socdesk.model.LogEvent;

import javax.swing.BorderFactory;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextField;
import javax.swing.Timer;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import java.awt.BorderLayout;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/** Every event, newest first, with a search box. */
class EventsPanel extends JPanel {
    private final Desk desk;
    private final RowTable<LogEvent> model = eventTable();
    private final JTextField search = new JTextField();
    private final JLabel count = Ui.quiet(" ");

    EventsPanel(Desk desk) {
        super(new BorderLayout(0, 12));
        this.desk = desk;
        setBorder(BorderFactory.createEmptyBorder(16, 20, 20, 20));
        search.putClientProperty("JTextField.placeholderText",
                "Search, for example: 203.0.113.45 failed   (every word must match)");
        var top = new JPanel(new BorderLayout(14, 0));
        top.add(search, BorderLayout.CENTER);
        top.add(count, BorderLayout.EAST);
        add(top, BorderLayout.NORTH);
        add(new JScrollPane(Ui.table(model, 160, 140, 120, 100, 460)), BorderLayout.CENTER);

        // Waits for a short pause in typing, so searching a big log stays smooth.
        var pause = new Timer(200, e -> refresh());
        pause.setRepeats(false);
        search.getDocument().addDocumentListener(new DocumentListener() {
            @Override
            public void insertUpdate(DocumentEvent e) {
                pause.restart();
            }

            @Override
            public void removeUpdate(DocumentEvent e) {
                pause.restart();
            }

            @Override
            public void changedUpdate(DocumentEvent e) {
                pause.restart();
            }
        });
        desk.whenChanged(this::refresh);
    }

    static RowTable<LogEvent> eventTable() {
        return new RowTable<>(List.of(
                new RowTable.Column<>("Time", e -> Ui.TIME.format(e.time())),
                new RowTable.Column<>("Event", LogEvent::type),
                new RowTable.Column<>("Address", LogEvent::ip),
                new RowTable.Column<>("User", LogEvent::user),
                new RowTable.Column<>("Details", e -> e.detail() + (e.status() > 0 ? " (" + e.status() + ")" : ""))));
    }

    static boolean matches(LogEvent event, String[] words) {
        String text = (event.source() + " " + event.type() + " " + event.ip() + " " + event.user() + " "
                + event.detail() + " " + event.status() + " " + event.time()).toLowerCase(Locale.ROOT);
        for (String word : words) {
            if (!text.contains(word)) {
                return false;
            }
        }
        return true;
    }

    private void refresh() {
        String[] words = search.getText().toLowerCase(Locale.ROOT).strip().split("\\s+");
        var found = new ArrayList<>(desk.events().stream().filter(e -> matches(e, words)).toList());
        Collections.reverse(found);
        model.show(found);
        count.setText(String.format(Locale.UK, "%,d of %,d events", found.size(), desk.events().size()));
    }
}
