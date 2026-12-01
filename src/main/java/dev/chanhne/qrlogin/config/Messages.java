package dev.chanhne.qrlogin.config;

import dev.chanhne.qrlogin.web.WebText;

import org.bukkit.ChatColor;
import org.bukkit.configuration.file.FileConfiguration;
import org.bukkit.configuration.file.YamlConfiguration;
import org.bukkit.plugin.java.JavaPlugin;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.logging.Level;

/**
 * All texts. Lookup order: {@code messages.<key>} in config.yml (older configs), the chosen
 * lang/&lt;language&gt;.yml, then the English file bundled in the jar. Also serves the phone pages.
 */
public final class Messages implements WebText {

    private static final String[] BUNDLED = {"en", "vi"};

    private final JavaPlugin plugin;
    private volatile FileConfiguration chosen;
    private volatile FileConfiguration fallback;

    public Messages(JavaPlugin plugin) {
        this.plugin = plugin;
        reload();
    }

    /** Re-reads config.yml overrides and the language files. */
    public void reload() {
        File dir = new File(plugin.getDataFolder(), "lang");
        dir.mkdirs();
        for (String code : BUNDLED) {
            if (!new File(dir, code + ".yml").exists()) {
                try {
                    plugin.saveResource("lang/" + code + ".yml", false);
                } catch (IllegalArgumentException e) {
                    // the jar has no lang/<code>.yml (resources in the wrong folder): keep running
                    plugin.getLogger().warning("lang/" + code + ".yml is missing from the plugin jar "
                            + "(it must be in src/main/resources/lang/).");
                }
            }
        }
        String code = plugin.getConfig().getString("language", "en").toLowerCase(Locale.ROOT).replaceAll("[^a-z_-]", "");
        File file = new File(dir, code + ".yml");
        FileConfiguration chosenNow = null;
        if (file.exists()) {
            try (InputStream in = new FileInputStream(file)) {
                chosenNow = YamlConfiguration.loadConfiguration(new InputStreamReader(in, StandardCharsets.UTF_8));
            } catch (Exception e) {
                plugin.getLogger().log(Level.WARNING, "Cannot read " + file.getName() + ": " + e.getMessage());
            }
        } else {
            plugin.getLogger().warning("Language file lang/" + code + ".yml not found; using English.");
        }
        FileConfiguration fb = null;
        try (InputStream in = plugin.getResource("lang/en.yml")) {
            if (in != null) {
                fb = YamlConfiguration.loadConfiguration(new InputStreamReader(in, StandardCharsets.UTF_8));
            }
        } catch (Exception e) {
            plugin.getLogger().log(Level.WARNING, "Cannot read the bundled English texts: " + e.getMessage());
        }
        this.chosen = chosenNow;
        this.fallback = fb;
    }

    private String raw(String key) {
        String v = plugin.getConfig().getString("messages." + key);
        if (v == null && chosen != null) {
            v = chosen.getString(key);
        }
        if (v == null && fallback != null) {
            v = fallback.getString(key);
        }
        return v;
    }

    /** In-game text: colour codes translated, {placeholders} replaced by the given key/value pairs. */
    public String get(String key, String... replacements) {
        String v = raw(key);
        if (v == null) {
            return key;
        }
        v = ChatColor.translateAlternateColorCodes('&', v);
        for (int i = 0; i + 1 < replacements.length; i += 2) {
            v = v.replace("{" + replacements[i] + "}", replacements[i + 1]); // values are inserted after colouring
        }
        return v;
    }

    /** Plain text for the phone pages. */
    @Override
    public String t(String key) {
        String v = raw(key);
        return v == null ? key : v;
    }
}
