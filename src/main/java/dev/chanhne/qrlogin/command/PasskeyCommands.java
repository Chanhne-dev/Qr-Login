package dev.chanhne.qrlogin.command;

import dev.chanhne.qrlogin.audit.Audit;
import dev.chanhne.qrlogin.bridge.AuthBridge;
import dev.chanhne.qrlogin.config.Messages;
import dev.chanhne.qrlogin.flow.LoginFlow;
import dev.chanhne.qrlogin.passkey.PasskeyService;
import dev.chanhne.qrlogin.passkey.StoredCredential;
import org.bukkit.entity.Player;
import org.bukkit.plugin.java.JavaPlugin;

import java.util.List;
import java.util.UUID;

/** /passkey list and /passkey remove, for players who are logged in. */
public final class PasskeyCommands {

    private final JavaPlugin plugin;
    private final LoginFlow flow;
    private final PasskeyService passkeys;
    private final AuthBridge bridge;
    private final Messages msg;
    private final Audit audit;

    public PasskeyCommands(JavaPlugin plugin, LoginFlow flow, PasskeyService passkeys, AuthBridge bridge,
                           Messages msg, Audit audit) {
        this.plugin = plugin;
        this.flow = flow;
        this.passkeys = passkeys;
        this.bridge = bridge;
        this.msg = msg;
        this.audit = audit;
    }

    public void list(final Player player) {
        if (!bridge.isAuthenticated(player)) {
            player.sendMessage(msg.get("need-login"));
            return;
        }
        final UUID id = player.getUniqueId();
        flow.runDb(new Runnable() {
            @Override
            public void run() {
                List<StoredCredential> list = passkeys.list(id);
                if (list.isEmpty()) {
                    CommandSupport.tell(plugin, player, msg.get("list-empty"));
                    return;
                }
                CommandSupport.printList(plugin, msg, player, list);
            }
        });
    }

    public void remove(final Player player, final String arg) {
        if (!bridge.isAuthenticated(player)) {
            player.sendMessage(msg.get("need-login"));
            return;
        }
        final UUID id = player.getUniqueId();
        flow.runDb(new Runnable() {
            @Override
            public void run() {
                int removed = CommandSupport.removeBy(passkeys, id, arg);
                if (removed > 0) {
                    audit.event(Audit.Type.PASSKEY_REMOVED, id, player.getName(), "removed " + removed + " by the player");
                }
                CommandSupport.tell(plugin, player, removed > 0 ? msg.get("removed") : msg.get("remove-usage"));
            }
        });
    }
}
