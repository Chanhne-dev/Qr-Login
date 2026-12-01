package dev.chanhne.qrlogin.command;

import dev.chanhne.qrlogin.compat.Compat;
import dev.chanhne.qrlogin.config.Messages;
import dev.chanhne.qrlogin.diag.SelfCheck;

import org.bukkit.command.CommandSender;
import org.bukkit.plugin.java.JavaPlugin;
import java.util.List;

/** /qrlogin doctor: runs the self-check on its own thread (it makes network calls) and reports back. */
public final class DoctorCommand {

    private DoctorCommand() {
    }

    public static void run(final JavaPlugin plugin, final CommandSender sender, final Messages msg, final SelfCheck.Input input) {
        Thread t = new Thread(new Runnable() {
            @Override
            public void run() {
                List<SelfCheck.Result> results = SelfCheck.run(input);
                Compat.reply(plugin, sender, msg.get("doctor-header"));
                for (SelfCheck.Result r : results) {
                    Compat.reply(plugin, sender, msg.get(r.ok ? "doctor-ok" : "doctor-fail", "text", r.text));
                }
            }
        }, "QrLogin-Doctor");
        t.setDaemon(true);
        t.start();
    }
}
