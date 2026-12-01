package dev.chanhne.qrlogin.qrmap;

import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.player.PlayerSwapHandItemsEvent;

/**
 * Off-hand swap protection. PlayerSwapHandItemsEvent only exists on 1.9+,
 * so this class is registered only when that event class is present.
 */
public final class SwapHandListener implements Listener {

    private final QrMapService service;

    public SwapHandListener(QrMapService service) {
        this.service = service;
    }

    @EventHandler(priority = EventPriority.HIGHEST, ignoreCancelled = true)
    public void onSwap(PlayerSwapHandItemsEvent e) {
        if (service.isQrMap(e.getMainHandItem()) || service.isQrMap(e.getOffHandItem())) {
            e.setCancelled(true);
        }
    }
}
