package dev.chanhne.qrlogin.command;

import dev.chanhne.qrlogin.config.Messages;
import org.bukkit.command.CommandSender;

/** /qrlogin help, /passkey help, /passkeyadmin help: the commands the sender may use. */
public final class HelpCommand {

    private static final String[] PLAYER = {"help-login", "help-register", "help-list", "help-remove"};
    private static final String[] ADMIN = {"help-admin-doctor", "help-admin-reload", "help-admin-list", "help-admin-remove",
            "help-admin-info", "help-admin-sessions", "help-admin-cancel", "help-admin-stats", "help-admin-audit"};

    private HelpCommand() {
    }

    public static void send(Messages msg, CommandSender sender) {
        sender.sendMessage(msg.get("help-header"));
        for (String key : PLAYER) {
            sender.sendMessage(msg.get(key));
        }
        if (sender.hasPermission(TabSuggestions.ADMIN_PERMISSION)) {
            sender.sendMessage(msg.get("help-admin-header"));
            for (String key : ADMIN) {
                sender.sendMessage(msg.get(key));
            }
        }
    }
}
