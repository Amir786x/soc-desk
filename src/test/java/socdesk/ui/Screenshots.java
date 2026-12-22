package socdesk.ui;

import com.formdev.flatlaf.FlatDarkLaf;
import socdesk.store.Store;

import javax.imageio.ImageIO;
import javax.swing.SwingUtilities;
import java.awt.RenderingHints;
import java.awt.image.BufferedImage;
import java.io.File;
import java.nio.file.Files;

/** Run this to make the pictures in the README again. It only uses the demo logs. */
public class Screenshots {
    public static void main(String[] args) throws Exception {
        FlatDarkLaf.setup();
        var store = new Store(Files.createTempDirectory("soc-desk"));
        var window = new MainWindow[1];
        SwingUtilities.invokeAndWait(() -> {
            window[0] = new MainWindow(store);
            window[0].setVisible(true);
            window[0].loadDemo();
        });
        Thread.sleep(2500);
        save(window[0], "dashboard");
        String[] names = {"", "incidents", "alerts", "events", "rules"};
        for (int tab = 1; tab < names.length; tab++) {
            int screen = tab;
            SwingUtilities.invokeAndWait(() -> window[0].showScreen(screen, screen == 2 ? 2 : 0));
            Thread.sleep(500);
            save(window[0], names[tab]);
        }
        System.exit(0);
    }

    private static void save(MainWindow window, String name) throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            var content = window.getContentPane();
            var picture = new BufferedImage(content.getWidth() * 2, content.getHeight() * 2, BufferedImage.TYPE_INT_RGB);
            var brush = picture.createGraphics();
            brush.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
            brush.scale(2, 2);
            content.paint(brush);
            brush.dispose();
            try {
                new File("docs").mkdirs();
                ImageIO.write(picture, "png", new File("docs/" + name + ".png"));
            } catch (java.io.IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
        });
        System.out.println("Saved docs/" + name + ".png");
    }
}
