package socdesk.ui;

import socdesk.model.Alert;
import socdesk.model.Severity;
import socdesk.model.Status;

import javax.swing.BorderFactory;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.UIManager;
import java.awt.BorderLayout;
import java.awt.GridLayout;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.stream.Collectors;

/** The overview: how busy things are, and who is causing trouble. */
class DashboardPanel extends JPanel {
    private record Source(String who, int alerts, Severity worst, String rules) {
        static Source of(String who, List<Alert> alerts) {
            return new Source(who, alerts.size(),
                    alerts.stream().map(Alert::severity).max(Comparator.naturalOrder()).orElseThrow(),
                    alerts.stream().map(Alert::rule).distinct().collect(Collectors.joining(", ")));
        }
    }

    private final Desk desk;
    private final JLabel incidents = Ui.heading("0", 30f);
    private final JLabel open = Ui.heading("0", 30f);
    private final JLabel critical = Ui.heading("0", 30f);
    private final JLabel real = Ui.heading("0", 30f);
    private final JLabel events = Ui.heading("0", 30f);
    private final ActivityChart chart = new ActivityChart();
    private final RowTable<Source> sources = new RowTable<>(List.of(
            new RowTable.Column<>("Address or account", Source::who),
            new RowTable.Column<>("Worst alert", Source::worst),
            new RowTable.Column<>("Alerts", Source::alerts),
            new RowTable.Column<>("What it did", Source::rules)));

    DashboardPanel(Desk desk) {
        super(new BorderLayout(0, 22));
        this.desk = desk;
        setBorder(BorderFactory.createEmptyBorder(20, 20, 20, 20));

        var tiles = new JPanel(new GridLayout(1, 5, 14, 0));
        tiles.add(tile("Open incidents", incidents));
        tiles.add(tile("Open alerts", open));
        tiles.add(tile("Critical and open", critical));
        tiles.add(tile("Confirmed attacks", real));
        tiles.add(tile("Events checked", events));

        var lower = new JPanel(new GridLayout(2, 1, 0, 22));
        lower.add(Ui.titled("Activity", chart));
        lower.add(Ui.titled("Who to look at first", new JScrollPane(Ui.table(sources, 150, 100, 60, 460))));
        add(tiles, BorderLayout.NORTH);
        add(lower, BorderLayout.CENTER);
        desk.whenChanged(this::refresh);
    }

    private static JPanel tile(String name, JLabel number) {
        var tile = new JPanel(new BorderLayout(0, 2));
        tile.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(UIManager.getColor("Component.borderColor")),
                BorderFactory.createEmptyBorder(12, 16, 12, 16)));
        tile.add(Ui.quiet(name), BorderLayout.NORTH);
        tile.add(number, BorderLayout.CENTER);
        return tile;
    }

    private void refresh() {
        List<Alert> stillOpen = desk.alerts().stream().filter(a -> desk.triageOf(a).status().isOpen()).toList();
        incidents.setText(number(desk.incidents().stream().filter(i -> desk.openIn(i) > 0).count()));
        open.setText(number(stillOpen.size()));
        critical.setText(number(stillOpen.stream().filter(a -> a.severity() == Severity.CRITICAL).count()));
        real.setText(number(desk.count(Status.REAL_ATTACK)));
        events.setText(number(desk.events().size()));
        chart.show(desk.events(), desk.alerts());

        var rows = new ArrayList<Source>();
        stillOpen.stream().collect(Collectors.groupingBy(Alert::who))
                .forEach((who, alerts) -> rows.add(Source.of(who, alerts)));
        rows.sort(Comparator.comparing(Source::worst).thenComparing(Source::alerts).reversed()
                .thenComparing(Source::who));
        sources.show(rows);
    }

    private static String number(long value) {
        return String.format(Locale.UK, "%,d", value);
    }
}
