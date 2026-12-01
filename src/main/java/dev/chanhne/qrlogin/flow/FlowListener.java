package dev.chanhne.qrlogin.flow;

import org.bukkit.event.EventHandler;
import org.bukkit.event.Listener;
import org.bukkit.event.player.PlayerJoinEvent;
import org.bukkit.event.player.PlayerQuitEvent;

/** Starts the QR login for returning players and cleans up when they leave. */
public final class FlowListener implements Listener {

    private final LoginFlow flow;

    public FlowListener(LoginFlow flow) {
        this.flow = flow;
    }

    @EventHandler
    public void onJoin(PlayerJoinEvent e) {
        flow.onJoin(e.getPlayer());
    }

    @EventHandler
    public void onQuit(PlayerQuitEvent e) {
        flow.onQuit(e.getPlayer());
    }
}
