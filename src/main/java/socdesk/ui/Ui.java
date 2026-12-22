package socdesk.ui;

import socdesk.model.Severity;

import javax.swing.BorderFactory;
import javax.swing.Icon;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.ListSelectionModel;
import javax.swing.UIManager;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.TableModel;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Font;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.time.format.DateTimeFormatter;
import java.util.Locale;
import java.util.Map;

/** Small building blocks shared by the screens. */
final class Ui {
    static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("d MMM yyyy HH:mm:ss", Locale.UK);
    static final DateTimeFormatter SHORT_TIME = DateTimeFormatter.ofPattern("d MMM HH:mm:ss", Locale.UK);
    private static final Map<Severity, Color> COLOURS = Map.of(
            Severity.LOW, new Color(0x9C9C9C),
            Severity.MEDIUM, new Color(0xFBB315),
            Severity.HIGH, new Color(0xF18A59),
            Severity.CRITICAL, new Color(0xDC3C3D));

    private Ui() {
    }

    /**
     * A label that shows its text exactly. Normally Swing treats text starting with "<html>"
     * as a web page, which would let an attacker's text in a log change this window.
     */
    static JLabel label(String text) {
        var label = new JLabel();
        label.putClientProperty("html.disable", true);
        label.setText(text);
        return label;
    }

    static JLabel heading(String text, float size) {
        JLabel label = label(text);
        label.setFont(label.getFont().deriveFont(Font.BOLD, size));
        return label;
    }

    static JLabel quiet(String text) {
        JLabel label = label(text);
        label.setForeground(UIManager.getColor("Label.disabledForeground"));
        return label;
    }

    /** Text that wraps onto more lines, and can be selected and copied. */
    static JTextArea paragraph() {
        var area = new JTextArea();
        area.setEditable(false);
        area.setLineWrap(true);
        area.setWrapStyleWord(true);
        area.setOpaque(false);
        area.setBorder(null);
        area.setFont(UIManager.getFont("Label.font"));
        return area;
    }

    static JPanel titled(String title, JComponent content) {
        var panel = new JPanel(new BorderLayout(0, 8));
        panel.add(heading(title, 15f), BorderLayout.NORTH);
        panel.add(content, BorderLayout.CENTER);
        return panel;
    }

    static JTable table(TableModel model, int... widths) {
        var table = new JTable(model);
        table.setDefaultRenderer(Object.class, new Cell());
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.setRowHeight(28);
        table.getTableHeader().setReorderingAllowed(false);
        for (int i = 0; i < widths.length; i++) {
            table.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        }
        return table;
    }

    static Icon dot(Severity severity) {
        return new Icon() {
            @Override
            public void paintIcon(Component c, Graphics g, int x, int y) {
                var brush = (Graphics2D) g.create();
                brush.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                brush.setColor(COLOURS.get(severity));
                brush.fillOval(x, y, getIconWidth(), getIconHeight());
                brush.dispose();
            }

            @Override
            public int getIconWidth() {
                return 10;
            }

            @Override
            public int getIconHeight() {
                return 10;
            }
        };
    }

    /** Shows severity as a coloured dot with its name, and everything else as plain text. */
    private static class Cell extends DefaultTableCellRenderer {
        Cell() {
            putClientProperty("html.disable", true);
        }

        @Override
        public Component getTableCellRendererComponent(JTable table, Object value, boolean selected,
                                                       boolean focused, int row, int column) {
            super.getTableCellRendererComponent(table, value, selected, false, row, column);
            setIcon(value instanceof Severity severity ? dot(severity) : null);
            setIconTextGap(8);
            setBorder(BorderFactory.createEmptyBorder(0, 8, 0, 8));
            return this;
        }
    }
}
