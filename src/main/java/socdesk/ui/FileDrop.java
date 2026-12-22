package socdesk.ui;

import javax.swing.TransferHandler;
import java.awt.datatransfer.DataFlavor;
import java.awt.datatransfer.UnsupportedFlavorException;
import java.io.File;
import java.io.IOException;
import java.util.List;
import java.util.function.Consumer;

/** Lets log files be dragged onto the window. */
class FileDrop extends TransferHandler {
    private final Consumer<List<File>> open;

    FileDrop(Consumer<List<File>> open) {
        this.open = open;
    }

    @Override
    public boolean canImport(TransferSupport drop) {
        return drop.isDataFlavorSupported(DataFlavor.javaFileListFlavor);
    }

    @Override
    @SuppressWarnings("unchecked") // this kind of drop is always a list of files
    public boolean importData(TransferSupport drop) {
        try {
            List<File> files = (List<File>) drop.getTransferable().getTransferData(DataFlavor.javaFileListFlavor);
            List<File> logs = files.stream().filter(File::isFile).toList();
            if (!logs.isEmpty()) {
                open.accept(logs);
            }
            return !logs.isEmpty();
        } catch (UnsupportedFlavorException | IOException e) {
            return false;
        }
    }
}
