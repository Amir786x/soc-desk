package socdesk.ui;

import socdesk.model.Alert;
import socdesk.model.LogEvent;
import socdesk.model.Status;
import socdesk.model.Triage;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import java.awt.BorderLayout;
import java.awt.CardLayout;
import java.awt.FlowLayout;
import java.util.List;

/** Where alerts are investigated: the list on the left, and the chosen one on the right. */
class AlertsPanel extends JPanel {
    private final Desk desk;
    private final RowTable<Alert> model;
    private final JTable table;
    private final JCheckBox showClosed = new JCheckBox("Show closed alerts");
    private final CardLayout cards = new CardLayout();
    private final JPanel right = new JPanel(cards);
    private final JLabel title = Ui.heading(" ", 19f);
    private final JLabel technique = Ui.quiet(" ");
    private final JTextArea summary = Ui.paragraph();
    private final JTextArea advice = Ui.paragraph();
    private final RowTable<LogEvent> evidence = EventsPanel.eventTable();
    private final JComboBox<Status> status = new JComboBox<>(Status.values());
    private final JTextArea note = new JTextArea(3, 20);
    private final JLabel saved = Ui.quiet(" ");
    private Alert current;

    AlertsPanel(Desk desk) {
        super(new BorderLayout(0, 12));
        this.desk = desk;
        setBorder(BorderFactory.createEmptyBorder(16, 20, 20, 20));
        model = new RowTable<>(List.of(
                new RowTable.Column<>("Severity", Alert::severity),
                new RowTable.Column<>("Alert", Alert::rule),
                new RowTable.Column<>("From", Alert::who),
                new RowTable.Column<>("Status", a -> desk.triageOf(a).status())));
        table = Ui.table(model, 90, 215, 115, 120);

        right.add(Ui.quiet("Choose an alert to investigate it."), "empty");
        right.add(details(), "alert");
        var split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, new JScrollPane(table), right);
        split.setResizeWeight(0.45);
        split.setDividerLocation(540);
        split.setBorder(null);
        add(showClosed, BorderLayout.NORTH);
        add(split, BorderLayout.CENTER);

        showClosed.addActionListener(e -> refresh());
        table.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting() && table.getSelectedRow() >= 0) {
                open(model.row(table.getSelectedRow()));
            }
        });
        desk.whenChanged(this::refresh);
    }

    private JPanel details() {
        var text = new JPanel();
        text.setLayout(new BoxLayout(text, BoxLayout.Y_AXIS));
        for (JComponent part : List.of(title, technique, summary, Ui.heading("What to do", 14f), advice)) {
            part.setAlignmentX(LEFT_ALIGNMENT);
            text.add(part);
            text.add(Box.createVerticalStrut(part == technique || part == summary ? 12 : 4));
        }

        note.setLineWrap(true);
        note.setWrapStyleWord(true);
        note.putClientProperty("JTextArea.placeholderText", "What did you find?");
        var save = new JButton("Save");
        var ignore = new JButton("Ignore this source");
        ignore.setToolTipText("Stop alerts about this address or account. You can undo it in Settings.");
        var controls = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        controls.add(status);
        controls.add(save);
        controls.add(ignore);
        controls.add(saved);
        var decision = new JPanel(new BorderLayout(0, 8));
        decision.add(new JScrollPane(note), BorderLayout.CENTER);
        decision.add(controls, BorderLayout.SOUTH);

        save.addActionListener(e -> {
            if (desk.decide(current, new Triage((Status) status.getSelectedItem(), note.getText().strip()))) {
                saved.setText("Saved");
            }
        });
        ignore.addActionListener(e -> desk.changeSettings(desk.settings().ignoring(current.who())));

        var panel = new JPanel(new BorderLayout(0, 14));
        panel.setBorder(BorderFactory.createEmptyBorder(0, 16, 0, 0));
        panel.add(text, BorderLayout.NORTH);
        panel.add(Ui.titled("Evidence", new JScrollPane(Ui.table(evidence, 170, 95, 115, 75, 240))),
                BorderLayout.CENTER);
        panel.add(Ui.titled("Your notes", decision), BorderLayout.SOUTH);
        return panel;
    }

    private void open(Alert alert) {
        boolean same = current != null && current.id().equals(alert.id());
        current = alert;
        title.setText(alert.rule() + ": " + alert.who());
        title.setIcon(Ui.dot(alert.severity()));
        technique.setText(alert.severity() + ". MITRE ATT&CK " + alert.technique() + "  ");
        summary.setText(alert.summary());
        advice.setText(alert.advice());
        evidence.show(alert.evidence());
        if (!same) { // new events can arrive while a note is being typed, so leave it alone
            status.setSelectedItem(desk.triageOf(alert).status());
            note.setText(desk.triageOf(alert).note());
            saved.setText(" ");
        }
        cards.show(right, "alert");
    }

    /** Selects an alert by its place in the list. */
    void select(int row) {
        table.setRowSelectionInterval(row, row);
    }

    /** Shows one alert, even if it is closed. */
    void openAlert(Alert alert) {
        if (!desk.triageOf(alert).status().isOpen() && !showClosed.isSelected()) {
            showClosed.setSelected(true);
            refresh();
        }
        for (int i = 0; i < model.rows().size(); i++) {
            if (model.row(i).id().equals(alert.id())) {
                select(i);
                table.scrollRectToVisible(table.getCellRect(i, 0, true));
            }
        }
    }

    private void refresh() {
        List<Alert> rows = desk.alerts().stream()
                .filter(a -> showClosed.isSelected() || desk.triageOf(a).status().isOpen()).toList();
        model.show(rows);
        if (current == null) {
            return;
        }
        for (int i = 0; i < rows.size(); i++) {
            if (rows.get(i).id().equals(current.id())) {
                select(i);
                return;
            }
        }
        current = null; // it was closed, ignored, or belongs to other logs
        cards.show(right, "empty");
    }
}
