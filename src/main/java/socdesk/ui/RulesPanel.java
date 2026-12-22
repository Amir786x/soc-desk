package socdesk.ui;

import socdesk.detect.RuleInfo;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import java.awt.BorderLayout;
import java.awt.Desktop;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.io.IOException;
import java.nio.file.Files;
import java.util.List;

/** Every rule in use, where rules can be switched off and new ones added. */
class RulesPanel extends JPanel {
    private final Desk desk;
    private final RowTable<RuleInfo> model;
    private final JLabel count = Ui.quiet(" ");
    private final JTextArea about = Ui.paragraph();
    private final JTextArea problems = Ui.paragraph();
    private final JPanel problemBox;

    RulesPanel(Desk desk) {
        super(new BorderLayout(0, 12));
        this.desk = desk;
        setBorder(BorderFactory.createEmptyBorder(16, 20, 20, 20));
        model = new RowTable<>(List.of(
                new RowTable.Column<>("On", rule -> desk.isOn(rule) ? "On" : "Off"),
                new RowTable.Column<>("Severity", RuleInfo::severity),
                new RowTable.Column<>("Rule", RuleInfo::name),
                new RowTable.Column<>("MITRE ATT&CK", RuleInfo::technique),
                new RowTable.Column<>("Type", RuleInfo::origin),
                new RowTable.Column<>("Alerts now", rule -> desk.alertsFrom(rule))));
        JTable table = Ui.table(model, 45, 90, 330, 280, 110, 80);

        var switchRule = new JButton("Switch on or off");
        var folder = new JButton("Open my rules folder");
        var reload = new JButton("Reload rules");
        switchRule.setEnabled(false);
        table.getSelectionModel().addListSelectionListener(e -> {
            int row = table.getSelectedRow();
            switchRule.setEnabled(row >= 0);
            about.setText(row < 0 ? "Choose a rule to see what it looks for." : model.row(row).about());
        });
        switchRule.addActionListener(e -> {
            int row = table.getSelectedRow();
            RuleInfo rule = model.row(row);
            desk.changeSettings(desk.settings().switching(rule.name(), !desk.isOn(rule)));
        });
        folder.addActionListener(e -> openFolder());
        reload.addActionListener(e -> desk.reloadRules());

        var buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        List.of(switchRule, folder, reload).forEach(buttons::add);
        var top = new JPanel(new BorderLayout());
        top.add(count, BorderLayout.WEST);
        top.add(buttons, BorderLayout.EAST);

        var scroll = new JScrollPane(problems);
        scroll.setPreferredSize(new Dimension(100, 90));
        problemBox = Ui.titled("Rules that could not be used", scroll);
        var bottom = new JPanel(new BorderLayout(0, 12));
        about.setRows(2);
        about.setText("Choose a rule to see what it looks for.");
        bottom.add(about, BorderLayout.NORTH);
        bottom.add(problemBox, BorderLayout.CENTER);
        add(top, BorderLayout.NORTH);
        add(new JScrollPane(table), BorderLayout.CENTER);
        add(bottom, BorderLayout.SOUTH);
        desk.whenChanged(this::refresh);
        refresh();
    }

    private void openFolder() {
        try {
            Files.createDirectories(desk.rulesFolder());
            Desktop.getDesktop().open(desk.rulesFolder().toFile());
        } catch (IOException | UnsupportedOperationException e) {
            desk.report("The folder could not be opened. It is " + desk.rulesFolder());
        }
    }

    private void refresh() {
        List<RuleInfo> rules = desk.rules();
        if (!rules.equals(model.rows())) {
            model.show(rules);
        } else {
            model.update();
        }
        count.setText(rules.size() + " rules. Sigma rules from sigmahq.io can be added to your folder.  ");
        problems.setText(String.join("\n", desk.ruleProblems()));
        problems.setCaretPosition(0);
        problemBox.setVisible(!desk.ruleProblems().isEmpty());
        revalidate();
    }
}
