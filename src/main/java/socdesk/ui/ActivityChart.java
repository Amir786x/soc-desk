package socdesk.ui;

import socdesk.model.Alert;
import socdesk.model.LogEvent;

import javax.swing.JComponent;
import javax.swing.ToolTipManager;
import javax.swing.UIManager;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.FontMetrics;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.event.MouseEvent;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/** A bar for each hour (or day, or month), with events that led to an alert picked out. */
class ActivityChart extends JComponent {
    private static final Color NORMAL = new Color(0x6F757C);
    private static final Color SUSPICIOUS = new Color(0xE76624);
    private static final int LEFT = 48;
    private static final int TOP = 34;
    private static final int BOTTOM = 28;
    private int[] normal = {};
    private int[] suspicious = {};
    private LocalDateTime start;
    private ChronoUnit unit = ChronoUnit.HOURS;

    ActivityChart() {
        setPreferredSize(new Dimension(600, 240));
        ToolTipManager.sharedInstance().registerComponent(this);
    }

    void show(List<LogEvent> events, List<Alert> alerts) {
        normal = new int[0];
        suspicious = new int[0];
        if (!events.isEmpty()) {
            LocalDateTime first = events.get(0).time();
            LocalDateTime last = events.get(events.size() - 1).time();
            unit = ChronoUnit.HOURS.between(first, last) <= 72 ? ChronoUnit.HOURS
                    : ChronoUnit.DAYS.between(first, last) <= 120 ? ChronoUnit.DAYS : ChronoUnit.MONTHS;
            start = begin(first);
            int bars = (int) Math.min(600, unit.between(start, begin(last)) + 1);
            normal = new int[bars];
            suspicious = new int[bars];

            // Compared by identity, because two different events can have the same contents.
            Set<LogEvent> evidence = Collections.newSetFromMap(new IdentityHashMap<>());
            alerts.forEach(alert -> evidence.addAll(alert.evidence()));
            for (LogEvent event : events) {
                int bar = (int) Math.min(bars - 1, unit.between(start, begin(event.time())));
                (evidence.contains(event) ? suspicious : normal)[bar]++;
            }
        }
        repaint();
    }

    private LocalDateTime begin(LocalDateTime time) {
        return unit == ChronoUnit.MONTHS
                ? time.withDayOfMonth(1).truncatedTo(ChronoUnit.DAYS) : time.truncatedTo(unit);
    }

    private double barWidth() {
        return (getWidth() - LEFT - 8) / (double) Math.max(1, normal.length);
    }

    @Override
    protected void paintComponent(Graphics graphics) {
        var g = (Graphics2D) graphics.create();
        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
        g.setFont(UIManager.getFont("Label.font"));
        FontMetrics letters = g.getFontMetrics();
        Color ink = UIManager.getColor("Label.foreground");
        Color quiet = UIManager.getColor("Label.disabledForeground");

        if (normal.length == 0) {
            g.setColor(quiet);
            g.drawString("Open some logs, or load the demo, to see activity here.", 0, TOP + 20);
            g.dispose();
            return;
        }
        drawKey(g, letters, ink);

        int most = 1;
        for (int i = 0; i < normal.length; i++) {
            most = Math.max(most, normal[i] + suspicious[i]);
        }
        int step = niceStep(most);
        int top = (int) Math.ceil(most / (double) step) * step;
        int floor = getHeight() - BOTTOM;
        double scale = (floor - TOP) / (double) top;

        for (int value = 0; value <= top; value += step) {
            int y = (int) Math.round(floor - value * scale);
            g.setColor(UIManager.getColor("Component.borderColor"));
            g.drawLine(LEFT, y, getWidth() - 8, y);
            g.setColor(quiet);
            String text = String.format(Locale.UK, "%,d", value);
            g.drawString(text, LEFT - 8 - letters.stringWidth(text), y + letters.getAscent() / 2 - 1);
        }

        double width = barWidth();
        int thick = (int) Math.max(1, Math.min(26, width - 2));
        for (int i = 0; i < normal.length; i++) {
            int x = (int) Math.round(LEFT + i * width + (width - thick) / 2);
            int low = height(normal[i], scale);
            int high = height(suspicious[i], scale);
            g.setColor(NORMAL);
            g.fillRect(x, floor - low, thick, low);
            int gap = low > 0 && high > 0 ? 2 : 0;
            g.setColor(SUSPICIOUS);
            g.fillRect(x, floor - low - gap - high, thick, high);
        }

        g.setColor(quiet);
        DateTimeFormatter format = DateTimeFormatter.ofPattern(
                unit == ChronoUnit.HOURS ? "HH:mm" : unit == ChronoUnit.DAYS ? "d MMM" : "MMM yyyy", Locale.UK);
        int every = (int) Math.max(1, Math.ceil((letters.stringWidth("MMM 2026") + 14) / width));
        for (int i = 0; i < normal.length; i += every) {
            String text = format.format(start.plus(i, unit));
            int x = (int) (LEFT + i * width + width / 2 - letters.stringWidth(text) / 2.0);
            g.drawString(text, Math.min(x, getWidth() - letters.stringWidth(text)), getHeight() - 8);
        }
        g.dispose();
    }

    private static int height(int count, double scale) {
        return count == 0 ? 0 : (int) Math.max(2, Math.round(count * scale));
    }

    private static void drawKey(Graphics2D g, FontMetrics letters, Color ink) {
        int x = LEFT;
        for (var item : List.of(new Object[]{SUSPICIOUS, "Led to an alert"}, new Object[]{NORMAL, "Other events"})) {
            g.setColor((Color) item[0]);
            g.fillRect(x, 6, 12, 12);
            g.setColor(ink);
            g.drawString((String) item[1], x + 18, 17);
            x += 18 + letters.stringWidth((String) item[1]) + 24;
        }
    }

    /** Picks round numbers for the side of the chart: 1, 2, 5, 10, 20, 50 and so on. */
    static int niceStep(int most) {
        for (int size = 1; ; size *= 10) {
            for (int step : new int[]{1, 2, 5}) {
                if (step * size * 4L >= most || size >= 100_000_000) {
                    return step * size;
                }
            }
        }
    }

    @Override
    public String getToolTipText(MouseEvent mouse) {
        int bar = (int) Math.floor((mouse.getX() - LEFT) / barWidth());
        if (bar < 0 || bar >= normal.length) {
            return null;
        }
        String when = DateTimeFormatter.ofPattern(unit == ChronoUnit.HOURS ? "d MMM, HH:mm" : "d MMM yyyy", Locale.UK)
                .format(start.plus(bar, unit));
        return when + ": " + suspicious[bar] + " led to an alert, " + normal[bar] + " other";
    }
}
