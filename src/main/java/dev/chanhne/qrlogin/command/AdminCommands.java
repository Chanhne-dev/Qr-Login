package dev.chanhne.qrlogin.command;

import dev.chanhne.qrlogin.audit.Audit;
import dev.chanhne.qrlogin.audit.AuditLog;
import dev.chanhne.qrlogin.compat.FloodgateHook;
import dev.chanhne.qrlogin.config.Messages;
import dev.chanhne.qrlogin.flow.LoginFlow;
import dev.chanhne.qrlogin.passkey.PasskeyService;
import dev.chanhne.qrlogin.passkey.StoredCredential;
import dev.chanhne.qrlogin.session.AuthSession;
import org.bukkit.Bukkit;
import org.bukkit.command.CommandSender;
import org.bukkit.plugin.java.JavaPlugin;

import java.util.List;
import java.util.UUID;

/**
 * /passkeyadmin: staff tools. Players are named by exact name (online, or joined before) or by UUID.
 * Database and file work runs on the plugin's database thread; replies hop back to the sender's thread.
 */
public final class AdminCommands {

    private static final int AUDIT_DEFAULT = 10;
    private static final int AUDIT_MAX = 50;
    private static final int AUDIT_LINE_MAX = 160;

    private final JavaPlugin plugin;
    private final LoginFlow flow;
    private final PasskeyService passkeys;
    private final Messages msg;
    private final AuditLog audit;

    public AdminCommands(JavaPlugin plugin, LoginFlow flow, PasskeyService passkeys, Messages msg, AuditLog audit) {
        this.plugin = plugin;
        this.flow = flow;
        this.passkeys = passkeys;
        this.msg = msg;
        this.audit = audit;
    }

    /** list &lt;player|uuid&gt; */
    public void list(final CommandSender sender, final String target) {
        final UUID id = CommandSupport.resolve(target);
        if (id == null) {
            sender.sendMessage(msg.get("admin-not-found"));
            return;
        }
        flow.runDb(new Runnable() {
            @Override
            public void run() {
                List<StoredCredential> list = passkeys.list(id);
                if (list.isEmpty()) {
                    CommandSupport.tell(plugin, sender, msg.get("admin-list-empty", "player", target));
                    return;
                }
                CommandSupport.tell(plugin, sender, msg.get("admin-list-header", "player", target));
                CommandSupport.printList(plugin, msg, sender, list);
            }
        });
    }

    /** remove &lt;player|uuid&gt; &lt;number|all&gt; */
    public void remove(final CommandSender sender, final String target, final String arg) {
        final UUID id = CommandSupport.resolve(target);
        if (id == null) {
            sender.sendMessage(msg.get("admin-not-found"));
            return;
        }
        flow.runDb(new Runnable() {
            @Override
            public void run() {
                int removed = CommandSupport.removeBy(passkeys, id, arg);
                if (removed > 0) {
                    audit.event(Audit.Type.PASSKEY_REMOVED, id, target, "removed " + removed + " by " + sender.getName());
                    CommandSupport.tell(plugin, sender, msg.get("admin-removed", "count", String.valueOf(removed), "player", target));
                } else {
                    CommandSupport.tell(plugin, sender, msg.get("admin-usage"));
                }
            }
        });
    }

    /** info &lt;player|uuid&gt;: passkeys, presence and pending QR of one player */
    public void info(final CommandSender sender, final String target) {
        final UUID id = CommandSupport.resolve(target);
        if (id == null) {
            sender.sendMessage(msg.get("admin-not-found"));
            return;
        }
        final boolean online = Bukkit.getPlayer(id) != null;
        final boolean bedrock = FloodgateHook.isBedrock(id);
        final LoginFlow.PendingInfo pending = flow.pendingFor(id);
        flow.runDb(new Runnable() {
            @Override
            public void run() {
                int count = passkeys.countFor(id);
                CommandSupport.tell(plugin, sender, msg.get("admin-info-header", "player", target, "uuid", id.toString()));
                CommandSupport.tell(plugin, sender, msg.get("admin-info-passkeys", "count", String.valueOf(count)));
                CommandSupport.tell(plugin, sender, msg.get("admin-info-state", "online", yesNo(online), "bedrock", yesNo(bedrock)));
                CommandSupport.tell(plugin, sender, pending == null
                        ? msg.get("admin-info-no-pending")
                        : msg.get("admin-info-pending", "type", typeName(pending.type), "seconds", String.valueOf(pending.secondsLeft)));
            }
        });
    }

    /** sessions: every QR that is waiting for a phone */
    public void sessions(CommandSender sender) {
        List<LoginFlow.PendingInfo> list = flow.pendingSessions();
        if (list.isEmpty()) {
            sender.sendMessage(msg.get("admin-sessions-empty"));
            return;
        }
        sender.sendMessage(msg.get("admin-sessions-header", "count", String.valueOf(list.size())));
        for (LoginFlow.PendingInfo p : list) {
            sender.sendMessage(msg.get("admin-sessions-line", "player", p.playerName, "type", typeName(p.type),
                    "seconds", String.valueOf(p.secondsLeft)));
        }
    }

    /** cancel &lt;player|uuid&gt;: drops the pending QR and takes the map away */
    public void cancel(CommandSender sender, String target) {
        UUID id = CommandSupport.resolve(target);
        if (id == null) {
            sender.sendMessage(msg.get("admin-not-found"));
            return;
        }
        sender.sendMessage(flow.cancelPending(id)
                ? msg.get("admin-cancelled", "player", target)
                : msg.get("admin-cancel-none", "player", target));
    }

    /** stats: totals */
    public void stats(final CommandSender sender) {
        final int pending = flow.pendingSessions().size();
        flow.runDb(new Runnable() {
            @Override
            public void run() {
                CommandSupport.tell(plugin, sender, msg.get("admin-stats", "accounts", String.valueOf(passkeys.countAccounts()),
                        "passkeys", String.valueOf(passkeys.countAll()), "pending", String.valueOf(pending)));
            }
        });
    }

    /** audit [lines]: the latest audit entries (10 by default, at most 50) */
    public void audit(final CommandSender sender, String linesArg) {
        if (audit == null || !audit.hasFile()) {
            sender.sendMessage(msg.get("admin-audit-disabled"));
            return;
        }
        int parsed = AUDIT_DEFAULT;
        if (linesArg != null) {
            try {
                parsed = Integer.parseInt(linesArg);
            } catch (NumberFormatException ignored) {
                // keep the default
            }
        }
        final int n = Math.max(1, Math.min(AUDIT_MAX, parsed));
        flow.runDb(new Runnable() {
            @Override
            public void run() {
                List<String> lines = audit.tail(n);
                if (lines.isEmpty()) {
                    CommandSupport.tell(plugin, sender, msg.get("admin-audit-empty"));
                    return;
                }
                CommandSupport.tell(plugin, sender, msg.get("admin-audit-header", "count", String.valueOf(lines.size())));
                for (String line : lines) {
                    String shown = line.length() > AUDIT_LINE_MAX ? line.substring(0, AUDIT_LINE_MAX) + "..." : line;
                    CommandSupport.tell(plugin, sender, msg.get("admin-audit-line", "line", shown));
                }
            }
        });
    }

    private String yesNo(boolean value) {
        return msg.get(value ? "word-yes" : "word-no");
    }

    private String typeName(AuthSession.Type type) {
        return msg.get(type == AuthSession.Type.LOGIN ? "type-login" : "type-register");
    }
}
