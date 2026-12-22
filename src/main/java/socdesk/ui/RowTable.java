package socdesk.ui;

import javax.swing.table.AbstractTableModel;
import java.util.List;
import java.util.function.Function;

/** A read-only table where each row is one object. */
class RowTable<T> extends AbstractTableModel {
    record Column<T>(String name, Function<T, Object> value) {
    }

    private final List<Column<T>> columns;
    private List<T> rows = List.of();

    RowTable(List<Column<T>> columns) {
        this.columns = columns;
    }

    void show(List<T> newRows) {
        rows = newRows;
        fireTableDataChanged();
    }

    /** Redraws the same rows, keeping the selection. */
    void update() {
        fireTableRowsUpdated(0, Math.max(0, rows.size() - 1));
    }

    T row(int index) {
        return rows.get(index);
    }

    List<T> rows() {
        return rows;
    }

    @Override
    public int getRowCount() {
        return rows.size();
    }

    @Override
    public int getColumnCount() {
        return columns.size();
    }

    @Override
    public String getColumnName(int column) {
        return columns.get(column).name();
    }

    @Override
    public Object getValueAt(int row, int column) {
        return columns.get(column).value().apply(rows.get(row));
    }
}
