package socdesk.ui;

import socdesk.model.Settings;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JDialog;
import javax.swing.JFrame;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSpinner;
import javax.swing.JTextArea;
import javax.swing.SpinnerNumberModel;
import java.awt.FlowLayout;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.util.function.Consumer;
import java.util.stream.Collectors;

/** Changes how sensitive the rules are. */
class SettingsDialog extends JDialog {
    private final JPanel form = new JPanel(new GridBagLayout());
    private int row;

    SettingsDialog(JFrame owner, Settings now, Consumer<Settings> whenSaved) {
        super(owner, "Settings", true);
        var failed = new JSpinner(new SpinnerNumberModel(now.failedLogins(), 2, 1000, 1));
        var minutes = new JSpinner(new SpinnerNumberModel(now.windowMinutes(), 1, 1440, 1));
        var missing = new JSpinner(new SpinnerNumberModel(now.missingPages(), 2, 10_000, 1));
        var ignored = new JTextArea(now.ignored().stream().sorted().collect(Collectors.joining("\n")), 5, 22);

        var save = new JButton("Save");
        save.addActionListener(e -> {
            whenSaved.accept(new Settings((int) failed.getValue(), (int) minutes.getValue(), (int) missing.getValue(),
                    ignored.getText().lines().map(String::strip).filter(s -> !s.isEmpty()).collect(Collectors.toSet()),
                    now.rulesOff()));
            dispose();
        });
        var cancel = new JButton("Cancel");
        cancel.addActionListener(e -> dispose());
        var buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        buttons.add(cancel);
        buttons.add(save);

        form.setBorder(BorderFactory.createEmptyBorder(16, 20, 16, 20));
        addRow("Failed logins that count as an attack", failed);
        addRow("Within this many minutes", minutes);
        addRow("Missing pages that count as scanning", missing);
        addRow("Never alert about (one on each line)", new JScrollPane(ignored));
        addRow("", buttons);
        setContentPane(form);
        getRootPane().setDefaultButton(save);
        pack();
        setLocationRelativeTo(owner);
    }

    private void addRow(String label, JComponent field) {
        var left = new GridBagConstraints();
        left.gridy = row;
        left.anchor = GridBagConstraints.FIRST_LINE_START;
        left.insets = new Insets(9, 0, 5, 18);
        form.add(Ui.label(label), left);
        var right = new GridBagConstraints();
        right.gridy = row++;
        right.gridx = 1;
        right.fill = GridBagConstraints.HORIZONTAL;
        right.insets = new Insets(5, 0, 5, 0);
        form.add(field, right);
    }
}
