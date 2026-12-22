package socdesk.store;

import socdesk.model.Settings;
import socdesk.model.Status;
import socdesk.model.Triage;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.HashMap;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.stream.Collectors;

/** Remembers settings and analyst notes between runs. */
public class Store {
    private final Path folder;

    public Store(Path folder) {
        this.folder = folder;
    }

    public static Store standard() {
        return new Store(Path.of(System.getProperty("user.home"), ".soc-desk"));
    }

    /** Where the analyst can put their own Sigma rules. */
    public Path rulesFolder() {
        return folder.resolve("rules");
    }

    public Map<String, Triage> loadTriage() throws IOException {
        var triage = new HashMap<String, Triage>();
        Properties saved = load("triage.properties");
        for (String key : saved.stringPropertyNames()) {
            // Each value is the status, a new line, then the note.
            String[] parts = saved.getProperty(key).split("\n", 2);
            try {
                triage.put(key, new Triage(Status.valueOf(parts[0]), parts.length > 1 ? parts[1] : ""));
            } catch (IllegalArgumentException e) {
                throw new IOException("triage.properties is damaged.", e);
            }
        }
        return triage;
    }

    public void saveTriage(Map<String, Triage> triage) throws IOException {
        var values = new Properties();
        triage.forEach((id, t) -> values.setProperty(id, t.status().name() + "\n" + t.note()));
        save("triage.properties", values);
    }

    public Settings loadSettings() throws IOException {
        Properties saved = load("settings.properties");
        if (saved.isEmpty()) {
            return Settings.STANDARD;
        }
        try {
            return new Settings(Integer.parseInt(saved.getProperty("failedLogins")),
                    Integer.parseInt(saved.getProperty("windowMinutes")),
                    Integer.parseInt(saved.getProperty("missingPages")),
                    list(saved, "ignored"), list(saved, "rulesOff"));
        } catch (IllegalArgumentException e) {
            throw new IOException("settings.properties is damaged.", e);
        }
    }

    private static Set<String> list(Properties saved, String name) {
        return saved.getProperty(name, "").lines().filter(line -> !line.isBlank()).collect(Collectors.toSet());
    }

    public void saveSettings(Settings settings) throws IOException {
        var values = new Properties();
        values.setProperty("failedLogins", String.valueOf(settings.failedLogins()));
        values.setProperty("windowMinutes", String.valueOf(settings.windowMinutes()));
        values.setProperty("missingPages", String.valueOf(settings.missingPages()));
        values.setProperty("ignored", String.join("\n", settings.ignored()));
        values.setProperty("rulesOff", String.join("\n", settings.rulesOff()));
        save("settings.properties", values);
    }

    private Properties load(String name) throws IOException {
        var values = new Properties();
        Path file = folder.resolve(name);
        if (Files.exists(file)) {
            try (var reader = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
                values.load(reader);
            } catch (IllegalArgumentException e) {
                throw new IOException(name + " is damaged.", e);
            }
        }
        return values;
    }

    /** Writes a new file, then swaps it in, so a crash cannot lose the old notes. */
    private void save(String name, Properties values) throws IOException {
        Files.createDirectories(folder);
        Path temporary = Files.createTempFile(folder, "new", ".tmp");
        try {
            try (var writer = Files.newBufferedWriter(temporary, StandardCharsets.UTF_8)) {
                values.store(writer, "soc-desk");
            }
            Files.move(temporary, folder.resolve(name), StandardCopyOption.REPLACE_EXISTING);
        } finally {
            Files.deleteIfExists(temporary);
        }
    }
}
