package socdesk.ui;

import socdesk.model.Alert;
import socdesk.model.Incident;
import socdesk.model.Status;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JCheckBox;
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
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.time.Duration;
import java.util.Collection;
import java.util.Comparator;
import java.util.List;
import java.util.function.Consumer;
import java.util.stream.Collectors;

/** Alerts joined up into whole attacks, each with its story in time order. */
class IncidentsPanel extends JPanel {
    private final Desk desk;
    private final Consumer<Alert> openAlert;
    private final RowTable<Incident> model;
    private final JTable table;
    private final JCheckBox showClosed = new JCheckBox("Show closed incidents");
    private final CardLayout cards = new CardLayout();
    private final JPanel right = new JPanel(cards);
    private final JLabel title = Ui.heading(" ", 19f);
    private final JTextArea summary = Ui.paragraph();
    private final StageStrip stages = new StageStrip();
    private final JTextArea steps = Ui.paragraph();
    private final RowTable<Alert> timeline = new RowTable<>(List.of(
            new RowTable.Column<>("Time", a -> Ui.SHORT_TIME.format(a.first())),
            new RowTable.Column<>("Severity", Alert::severity),
            new RowTable.Column<>("Stage", Alert::tactic),
            new RowTable.Column<>("What happened", Alert::rule),
            new RowTable.Column<>("By or to", Alert::who)));
    private Incident current;

    IncidentsPanel(Desk desk, Consumer<Alert> openAlert) {
        super(new BorderLayout(0, 12));
        this.desk = desk;
        this.openAlert = openAlert;
        setBorder(BorderFactory.createEmptyBorder(16, 20, 20, 20));
        model = new RowTable<>(List.of(
                new RowTable.Column<>("Severity", Incident::severity),
                new RowTable.Column<>("Incident", Incident::title),
                new RowTable.Column<>("Stages", i -> i.stages().size()),
                new RowTable.Column<>("Open alerts", i -> desk.openIn(i) + " of " + i.alerts().size())));
        table = Ui.table(model, 90, 270, 55, 85);

        right.add(Ui.quiet("Choose an incident to see its story."), "empty");
        right.add(details(), "incident");
        var split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, new JScrollPane(table), right);
        split.setResizeWeight(0.4);
        split.setDividerLocation(450);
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
        for (JComponent part : List.of(title, summary, stages, Ui.heading("What to do", 14f), steps)) {
            part.setAlignmentX(LEFT_ALIGNMENT);
            text.add(part);
            text.add(Box.createVerticalStrut(part == summary || part == stages ? 12 : 4));
        }

        JTable story = Ui.table(timeline, 120, 90, 160, 235, 115);
        story.setToolTipText("Double-click to investigate this alert");
        story.addMouseListener(new MouseAdapter() {
            @Override
            public void mouseClicked(MouseEvent mouse) {
                if (mouse.getClickCount() == 2 && story.getSelectedRow() >= 0) {
                    openAlert.accept(timeline.row(story.getSelectedRow()));
                }
            }
        });

        var real = new JButton("Close as real attack");
        var falseAlarm = new JButton("Close as false alarm");
        var reopen = new JButton("Reopen");
        real.addActionListener(e -> desk.decideAll(current.alerts(), Status.REAL_ATTACK));
        falseAlarm.addActionListener(e -> desk.decideAll(current.alerts(), Status.FALSE_ALARM));
        reopen.addActionListener(e -> desk.decideAll(current.alerts(), Status.INVESTIGATING));
        var buttons = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        List.of(real, falseAlarm, reopen).forEach(buttons::add);

        var panel = new JPanel(new BorderLayout(0, 14));
        panel.setBorder(BorderFactory.createEmptyBorder(0, 16, 0, 0));
        panel.add(text, BorderLayout.NORTH);
        panel.add(Ui.titled("Timeline", new JScrollPane(story)), BorderLayout.CENTER);
        panel.add(buttons, BorderLayout.SOUTH);
        return panel;
    }

    private void open(Incident incident) {
        current = incident;
        title.setText(incident.title());
        title.setIcon(Ui.dot(incident.severity()));
        summary.setText(summary(incident));
        stages.show(incident.stages());
        steps.setText(steps(incident));
        timeline.show(incident.alerts());
        cards.show(right, "incident");
    }

    static String summary(Incident incident) {
        int alerts = incident.alerts().size();
        int stages = incident.stages().size();
        String text = alerts + (alerts == 1 ? " alert" : " alerts") + " over "
                + length(Duration.between(incident.first(), incident.last()))
                + ", reaching " + stages + (stages == 1 ? " stage" : " stages") + " of an attack.";
        if (!incident.addresses().isEmpty()) {
            text += " From " + list(incident.addresses()) + ".";
        }
        if (!incident.accounts().isEmpty()) {
            text += " Accounts involved: " + list(incident.accounts()) + ".";
        }
        return text;
    }

    /** The advice from the three most serious alerts, which is the order to act in. */
    static String steps(Incident incident) {
        List<String> advice = incident.alerts().stream()
                .sorted(Comparator.comparing(Alert::severity).reversed()).map(Alert::advice).distinct().limit(3).toList();
        var text = new StringBuilder();
        for (int i = 0; i < advice.size(); i++) {
            text.append(i == 0 ? "" : "\n").append(advice.size() == 1 ? "" : i + 1 + ". ").append(advice.get(i));
        }
        return text.toString();
    }

    private static String list(Collection<String> items) {
        String shown = items.stream().limit(4).collect(Collectors.joining(", "));
        return items.size() > 4 ? shown + " and " + (items.size() - 4) + " more" : shown;
    }

    private static String length(Duration time) {
        long minutes = time.toMinutes();
        return minutes < 1 ? "less than a minute" : minutes == 1 ? "1 minute" : minutes < 120 ? minutes + " minutes"
                : time.toHours() < 48 ? time.toHours() + " hours" : time.toDays() + " days";
    }

    /** Selects an incident by its place in the list. */
    void select(int row) {
        table.setRowSelectionInterval(row, row);
    }

    void open(String id) {
        for (int i = 0; i < model.rows().size(); i++) {
            if (model.row(i).id().equals(id)) {
                select(i);
            }
        }
    }

    private void refresh() {
        String chosen = current == null ? "" : current.id();
        List<Incident> rows = desk.incidents().stream()
                .filter(i -> showClosed.isSelected() || desk.openIn(i) > 0).toList();
        model.show(rows);
        current = null;
        open(chosen);
        if (current == null) {
            cards.show(right, "empty");
        }
    }
}
