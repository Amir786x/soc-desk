package socdesk.ui;

import socdesk.model.Tactic;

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
import java.util.Set;

/** Shows how far an attack got: one block for each stage, lit up if it was reached. */
class StageStrip extends JComponent {
    private static final Tactic[] STAGES = {Tactic.RECONNAISSANCE, Tactic.INITIAL_ACCESS, Tactic.EXECUTION,
            Tactic.PERSISTENCE, Tactic.PRIVILEGE_ESCALATION, Tactic.DEFENSE_EVASION, Tactic.CREDENTIAL_ACCESS,
            Tactic.DISCOVERY, Tactic.LATERAL_MOVEMENT, Tactic.COLLECTION, Tactic.COMMAND_AND_CONTROL,
            Tactic.EXFILTRATION, Tactic.IMPACT};
    private static final Color REACHED = new Color(0xE76624);
    private Set<Tactic> reached = Set.of();

    StageStrip() {
        setPreferredSize(new Dimension(520, 34));
        setMaximumSize(new Dimension(Integer.MAX_VALUE, 34));
        ToolTipManager.sharedInstance().registerComponent(this);
    }

    void show(Set<Tactic> stages) {
        reached = stages;
        repaint();
    }

    private double step() {
        return (getWidth() + 3) / (double) STAGES.length;
    }

    @Override
    protected void paintComponent(Graphics graphics) {
        var g = (Graphics2D) graphics.create();
        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
        g.setFont(UIManager.getFont("Label.font").deriveFont(10f));
        FontMetrics letters = g.getFontMetrics();
        for (int i = 0; i < STAGES.length; i++) {
            boolean on = reached.contains(STAGES[i]);
            int x = (int) Math.round(i * step());
            int width = (int) Math.round((i + 1) * step()) - x - 3;
            g.setColor(on ? REACHED : UIManager.getColor("Component.borderColor"));
            g.fillRoundRect(x, 0, width, 8, 4, 4);
            g.setColor(UIManager.getColor(on ? "Label.foreground" : "Label.disabledForeground"));
            String text = STAGES[i].shortLabel();
            while (letters.stringWidth(text) > width && text.length() > 2) {
                text = text.substring(0, text.length() - 2) + "\u2026";
            }
            g.drawString(text, x, 24);
        }
        g.dispose();
    }

    @Override
    public String getToolTipText(MouseEvent mouse) {
        int i = (int) (mouse.getX() / step());
        return i < 0 || i >= STAGES.length ? null
                : STAGES[i] + (reached.contains(STAGES[i]) ? ": reached" : ": not seen");
    }
}
