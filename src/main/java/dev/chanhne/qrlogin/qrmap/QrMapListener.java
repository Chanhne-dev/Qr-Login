package dev.chanhne.qrlogin.qrmap;

import org.bukkit.entity.Player;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.inventory.InventoryClickEvent;
import org.bukkit.event.inventory.InventoryDragEvent;
import org.bukkit.event.player.PlayerDropItemEvent;
import org.bukkit.event.player.PlayerJoinEvent;
import org.bukkit.event.player.PlayerQuitEvent;

/** Keeps the QR map in place and makes sure it never leaks into real inventories. */
public final class QrMapListener implements Listener {

    private final QrMapService service;

    public QrMapListener(QrMapService service) {
        this.service = service;
    }

    @EventHandler(priority = EventPriority.HIGHEST, ignoreCancelled = true)
    public void onDrop(PlayerDropItemEvent e) {
        if (service.isQrMap(e.getItemDrop().getItemStack())) {
            e.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.HIGHEST, ignoreCancelled = true)
    public void onClick(InventoryClickEvent e) {
        if (service.isQrMap(e.getCurrentItem()) || service.isQrMap(e.getCursor())) {
            e.setCancelled(true);
            return;
        }
        // number-key swap onto the QR slot
        if (e.getHotbarButton() >= 0 && e.getWhoClicked() instanceof Player) {
            Player p = (Player) e.getWhoClicked();
            if (service.isQrMap(p.getInventory().getItem(e.getHotbarButton()))) {
                e.setCancelled(true);
            }
        }
    }

    @EventHandler(priority = EventPriority.HIGHEST, ignoreCancelled = true)
    public void onDrag(InventoryDragEvent e) {
        if (service.isQrMap(e.getOldCursor())) {
            e.setCancelled(true);
        }
    }

    @EventHandler
    public void onJoin(PlayerJoinEvent e) {
        // leftover from a crash / unclean shutdown
        service.cleanup(e.getPlayer());
    }

    @EventHandler
    public void onQuit(PlayerQuitEvent e) {
        service.hide(e.getPlayer());
    }
}
