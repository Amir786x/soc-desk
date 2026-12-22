package socdesk.ui;

import socdesk.model.LogEvent;
import socdesk.parse.LiveFile;
import socdesk.parse.LogReader;
import socdesk.report.HtmlReport;
import socdesk.store.Store;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.JButton;
import javax.swing.JFileChooser;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JMenuItem;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import javax.swing.JTabbedPane;
import javax.swing.JToolBar;
import javax.swing.SwingWorker;
import javax.swing.Timer;
import java.awt.BorderLayout;
import java.awt.Desktop;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutionException;
import java.util.function.Consumer;

/** The main window: the buttons along the top and the three screens. */
public class MainWindow extends JFrame {
    /** Something slow that is done in the background. */
    private interface Work<T> {
        T run() throws IOException;
    }

    private final Desk desk;
    private final AlertsPanel alertsPanel;
    private final IncidentsPanel incidentsPanel;
    private final JTabbedPane tabs = new JTabbedPane();
    private final JButton live = new JButton("Go live");
    private final JButton export = new JButton("Export report...");
    private final JLabel status = Ui.quiet("Open some logs, drop them on this window, or load the demo.");
    private Timer liveTimer;

    public MainWindow(Store store) {
        super("soc-desk");
        desk = new Desk(store, this::problem);
        alertsPanel = new AlertsPanel(desk);
        incidentsPanel = new IncidentsPanel(desk, alert -> {
            tabs.setSelectedComponent(alertsPanel);
            alertsPanel.openAlert(alert);
        });
        setDefaultCloseOperation(EXIT_ON_CLOSE);
        tabs.addTab("Dashboard", new DashboardPanel(desk));
        tabs.addTab("Incidents", incidentsPanel);
        tabs.addTab("Alerts", alertsPanel);
        tabs.addTab("Events", new EventsPanel(desk));
        tabs.addTab("Rules", new RulesPanel(desk));

        var content = new JPanel(new BorderLayout());
        content.add(toolbar(), BorderLayout.NORTH);
        content.add(tabs, BorderLayout.CENTER);
        status.setBorder(BorderFactory.createEmptyBorder(6, 20, 10, 20));
        content.add(status, BorderLayout.SOUTH);
        setContentPane(content);
        setSize(1180, 780);
        setLocationRelativeTo(null);

        export.setEnabled(false);
        desk.whenChanged(() -> {
            long open = desk.alerts().stream().filter(a -> desk.triageOf(a).status().isOpen()).count();
            long attacks = desk.incidents().stream().filter(i -> desk.openIn(i) > 0).count();
            tabs.setTitleAt(1, attacks == 0 ? "Incidents" : "Incidents (" + attacks + ")");
            tabs.setTitleAt(2, open == 0 ? "Alerts" : "Alerts (" + open + ")");
            export.setEnabled(!desk.events().isEmpty());
        });
        setTransferHandler(new FileDrop(this::openLogs));
        desk.loadSaved();
    }

    private JToolBar toolbar() {
        var open = new JButton("Open logs...");
        var demo = new JButton("Load demo");
        var settings = new JButton("Settings...");
        open.addActionListener(e -> openLogs());
        demo.addActionListener(e -> loadDemo());
        export.addActionListener(e -> exportReport());
        settings.addActionListener(e -> new SettingsDialog(this, desk.settings(), desk::changeSettings).setVisible(true));

        var watch = new JMenuItem("Watch a log file...");
        var play = new JMenuItem("Play a demo attack");
        watch.addActionListener(e -> watchFile());
        play.addActionListener(e -> playDemo());
        var choices = new JPopupMenu();
        choices.add(watch);
        choices.add(play);
        live.addActionListener(e -> {
            if (liveTimer == null) {
                choices.show(live, 0, live.getHeight());
            } else {
                stopLive("Live mode stopped.");
            }
        });

        var bar = new JToolBar();
        bar.setFloatable(false);
        bar.setBorder(BorderFactory.createEmptyBorder(10, 16, 6, 16));
        for (JButton button : List.of(open, demo, live)) {
            bar.add(button);
            bar.addSeparator();
        }
        bar.add(Box.createHorizontalGlue());
        bar.add(export);
        bar.addSeparator();
        bar.add(settings);
        return bar;
    }

    private void openLogs() {
        var chooser = new JFileChooser();
        chooser.setMultiSelectionEnabled(true);
        if (chooser.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        openLogs(List.of(chooser.getSelectedFiles()));
    }

    private void openLogs(List<File> files) {
        stopLive("Reading logs...");
        inBackground(() -> {
            var events = new ArrayList<LogEvent>();
            for (File file : files) {
                List<LogEvent> found = LogReader.readFile(file.toPath());
                if (found.isEmpty()) {
                    throw new IOException("Nothing was recognised in " + file.getName()
                            + ". It reads Linux auth, Apache, Nginx and exported Windows logs.");
                }
                events.addAll(found);
            }
            return events;
        }, events -> {
            desk.replaceEvents(events);
            status.setText(files.size() == 1 ? "Showing " + files.get(0).getName() : "Showing " + files.size() + " files");
        });
    }

    void loadDemo() {
        stopLive("Loading the demo...");
        inBackground(MainWindow::demoEvents, events -> {
            desk.replaceEvents(events);
            status.setText("Showing the demo: made-up logs from one day at a small company.");
        });
    }

    private static List<LogEvent> demoEvents() throws IOException {
        var events = new ArrayList<LogEvent>();
        for (String name : List.of("auth.log", "access.log", "windows.csv")) {
            events.addAll(new LogReader(ZoneOffset.UTC).readAll(demoFile(name)));
        }
        return events;
    }

    private static InputStream demoFile(String name) throws IOException {
        InputStream file = MainWindow.class.getResourceAsStream("/demo/" + name);
        if (file == null) {
            throw new IOException("The demo file " + name + " is missing.");
        }
        return file;
    }

    private void watchFile() {
        var chooser = new JFileChooser();
        if (chooser.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        Path path = chooser.getSelectedFile().toPath();
        var file = new LiveFile(path);
        desk.replaceEvents(List.of());
        startLive(1000, () -> {
            Timer mine = liveTimer;
            mine.stop(); // wait for this read to finish before the next one starts
            inBackground(file::readNew, events -> {
                if (liveTimer == mine) { // live mode could have been stopped while reading
                    if (!events.isEmpty()) {
                        desk.addEvents(events);
                    }
                    mine.start();
                }
            });
        });
        status.setText("Watching " + path.getFileName() + " for new events.");
    }

    private record DemoAttack(List<LogEvent> before, ArrayDeque<String> lines) {
    }

    private void playDemo() {
        stopLive("Loading the demo...");
        inBackground(() -> {
            try (InputStream input = demoFile("live.log")) {
                String text = new String(input.readAllBytes(), StandardCharsets.UTF_8);
                return new DemoAttack(demoEvents(), new ArrayDeque<>(text.lines().toList()));
            }
        }, demo -> {
            var reader = new LogReader(ZoneOffset.UTC);
            desk.replaceEvents(demo.before());
            startLive(450, () -> {
                if (demo.lines().isEmpty()) {
                    stopLive("The demo attack has finished. See the whole story on the Incidents screen.");
                } else {
                    desk.addEvents(reader.readLine(demo.lines().poll()));
                }
            });
            status.setText("Live demo: watch the counts at the top as an attack unfolds.");
        });
    }

    private void startLive(int delay, Runnable step) {
        stopLive(" ");
        liveTimer = new Timer(delay, e -> step.run());
        liveTimer.start();
        live.setText("Stop live");
    }

    private void stopLive(String message) {
        if (liveTimer != null) {
            liveTimer.stop();
            liveTimer = null;
        }
        live.setText("Go live");
        status.setText(message);
    }

    private void exportReport() {
        var chooser = new JFileChooser();
        chooser.setSelectedFile(new File("incident-report.html"));
        if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        Path target = chooser.getSelectedFile().toPath();
        if (Files.exists(target) && JOptionPane.showConfirmDialog(this, Ui.label("Replace " + target.getFileName() + "?"),
                "Export report", JOptionPane.OK_CANCEL_OPTION) != JOptionPane.OK_OPTION) {
            return;
        }
        String page = HtmlReport.write(desk.events(), desk.incidents(), desk.triage(), LocalDateTime.now());
        inBackground(() -> {
            Files.writeString(target, page);
            if (Desktop.isDesktopSupported() && Desktop.getDesktop().isSupported(Desktop.Action.BROWSE)) {
                Desktop.getDesktop().browse(target.toUri());
            }
            return target;
        }, done -> status.setText("Report saved as " + done.getFileName()));
    }

    /** Runs slow work without freezing the window, then uses the result on the window's thread. */
    private <T> void inBackground(Work<T> work, Consumer<T> then) {
        new SwingWorker<T, Void>() {
            @Override
            protected T doInBackground() throws IOException {
                return work.run();
            }

            @Override
            protected void done() {
                try {
                    then.accept(get());
                } catch (ExecutionException e) {
                    stopLive(" ");
                    problem(String.valueOf(e.getCause().getMessage()));
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
        }.execute();
    }

    private void problem(String message) {
        JOptionPane.showMessageDialog(this, Ui.label(message), "soc-desk", JOptionPane.WARNING_MESSAGE);
    }

    /** Used by the screenshot tool. */
    void showScreen(int tab, int row) {
        tabs.setSelectedIndex(tab);
        if (tab == 1) {
            incidentsPanel.select(row);
        } else if (tab == 2) {
            alertsPanel.select(row);
        }
    }
}
