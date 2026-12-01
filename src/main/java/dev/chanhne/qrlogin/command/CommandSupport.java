package dev.chanhne.qrlogin.command;

import dev.chanhne.qrlogin.compat.Compat;
import dev.chanhne.qrlogin.config.Messages;
import dev.chanhne.qrlogin.passkey.PasskeyService;
import dev.chanhne.qrlogin.passkey.StoredCredential;
import org.bukkit.Bukkit;
import org.bukkit.OfflinePlayer;
import org.bukkit.command.CommandSender;
import org.bukkit.entity.Player;
import org.bukkit.plugin.java.JavaPlugin;

import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.List;
import java.util.UUID;

/** Pieces shared by the player and the staff commands. */
final class CommandSupport {

    private CommandSupport() {
    }

    static void tell(JavaPlugin plugin, CommandSender to, String text) {
        Compat.reply(plugin, to, text);
    }

    /** Database thread. "all" or a 1-based number from the list; returns how many were removed. */
    static int removeBy(PasskeyService passkeys, UUID id, String arg) {
        if ("all".equalsIgnoreCase(arg)) {
            return passkeys.removeAll(id);
        }
        try {
            int n = Integer.parseInt(arg);
            List<StoredCredential> list = passkeys.list(id);
            if (n >= 1 && n <= list.size() && passkeys.remove(id, list.get(n - 1).credentialId)) {
                return 1;
            }
        } catch (NumberFormatException ignored) {
            // not a number: nothing removed
        }
        return 0;
    }

    static void printList(JavaPlugin plugin, Messages msg, CommandSender to, List<StoredCredential> list) {
        SimpleDateFormat fmt = new SimpleDateFormat("yyyy-MM-dd");
        for (int i = 0; i < list.size(); i++) {
            StoredCredential c = list.get(i);
            String label = c.label == null || c.label.isEmpty() ? "-" : c.label;
            tell(plugin, to, msg.get("list-line", "n", String.valueOf(i + 1), "label", label,
                    "date", fmt.format(new Date(c.createdAt))));
        }
    }

    /** A UUID, an online player, or a known offline player (exact name). Null when unknown. */
    static UUID resolve(String arg) {
        try {
            return UUID.fromString(arg);
        } catch (IllegalArgumentException ignored) {
            // not a UUID
        }
        Player online = Bukkit.getPlayerExact(arg);
        if (online != null) {
            return online.getUniqueId();
        }
        OfflinePlayer offline = Bukkit.getOfflinePlayer(arg);
        return offline == null ? null : offline.getUniqueId();
    }
}
