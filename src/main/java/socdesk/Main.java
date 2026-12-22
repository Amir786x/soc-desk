package socdesk;

import com.formdev.flatlaf.FlatDarkLaf;
import socdesk.store.Store;
import socdesk.ui.MainWindow;

import javax.swing.SwingUtilities;

public class Main {
    public static void main(String[] args) {
        FlatDarkLaf.setup();
        SwingUtilities.invokeLater(() -> new MainWindow(Store.standard()).setVisible(true));
    }
}
