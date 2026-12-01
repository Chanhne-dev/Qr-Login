package dev.chanhne.qrlogin.qrmap;

import dev.chanhne.qrlogin.compat.Compat;

import org.bukkit.Bukkit;
import org.bukkit.ChatColor;
import org.bukkit.World;
import org.bukkit.entity.Player;
import org.bukkit.inventory.ItemStack;
import org.bukkit.inventory.PlayerInventory;
import org.bukkit.inventory.meta.ItemMeta;
import org.bukkit.map.MapRenderer;
import org.bukkit.map.MapView;
import org.bukkit.plugin.java.JavaPlugin;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Shows a per-player QR code on a map item.
 * show() / hide() / cleanup() touch the player's inventory, so on Folia
 * call them from the player's own thread (EntityScheduler).
 */
public final class QrMapService {

    private static final class Held {
        final int slot;
        final ItemStack previous;

        Held(int slot, ItemStack previous) {
            this.slot = slot;
            this.previous = previous;
        }
    }

    private final JavaPlugin plugin;
    private final QrMapRenderer renderer = new QrMapRenderer();
    private final Map<UUID, Held> held = new ConcurrentHashMap<UUID, Held>();
    private volatile MapView view;
    /**
     * Id of the one shared MapView. Every QR map item carries it, so it identifies our items on any
     * version (lore does not survive Paper's text-component round trip). Known from config at startup,
     * so leftovers from before a restart are recognised too.
     */
    private volatile int viewId;

    public QrMapService(JavaPlugin plugin) {
        this.plugin = plugin;
        this.viewId = plugin.getConfig().getInt("qr-map-id", -1);
    }

    /** Put the QR for {@code url} into the player's selected hotbar slot. */
    public boolean show(Player player, String url) {
        byte[] frame;
        try {
            frame = QrBitmap.encode(url);
        } catch (IllegalArgumentException e) {
            plugin.getLogger().warning("QR encode failed: " + e.getMessage());
            return false;
        }

        UUID id = player.getUniqueId();
        renderer.setFrame(id, frame);

        if (held.containsKey(id)) {
            return true; // already holding the map, frame was just refreshed
        }

        ItemStack item = Compat.newMapItem(mapView(player.getWorld()));
        ItemMeta meta = item.getItemMeta();
        meta.setDisplayName(ChatColor.GREEN + "Scan to login");
        meta.setLore(Arrays.asList(ChatColor.GRAY + "Scan with your phone"));
        item.setItemMeta(meta);

        PlayerInventory inv = player.getInventory();
        int slot = inv.getHeldItemSlot();
        held.put(id, new Held(slot, inv.getItem(slot)));
        inv.setItem(slot, item);
        return true;
    }

    /** Remove the QR and restore whatever was in the slot before. */
    public void hide(Player player) {
        UUID id = player.getUniqueId();
        renderer.removeFrame(id);
        Held h = held.remove(id);

        PlayerInventory inv = player.getInventory();
        if (h != null && isQrMap(inv.getItem(h.slot))) {
            inv.setItem(h.slot, h.previous);
        }
        cleanup(player); // in case a copy ended up somewhere else
    }

    /** Strip any QR map still in the inventory (e.g. after a crash). */
    public void cleanup(Player player) {
        PlayerInventory inv = player.getInventory();
        for (int i = 0; i < inv.getSize(); i++) {
            if (isQrMap(inv.getItem(i))) {
                inv.setItem(i, null);
            }
        }
        try {
            if (isQrMap(inv.getItemInOffHand())) {
                inv.setItemInOffHand(null);
            }
        } catch (NoSuchMethodError ignored) {
            // 1.8: no off hand
        }
    }

    public void shutdown() {
        renderer.clear();
        held.clear();
    }

    public boolean isQrMap(ItemStack item) {
        int id = viewId;
        return id >= 0 && Compat.mapIdOf(item) == id;
    }

    private synchronized MapView mapView(World world) {
        if (view != null) {
            return view;
        }
        int savedId = plugin.getConfig().getInt("qr-map-id", -1);
        MapView v = savedId >= 0 ? Compat.getMap(savedId) : null;
        if (v == null) {
            v = Bukkit.createMap(world);
            plugin.getConfig().set("qr-map-id", Compat.mapId(v));
            plugin.saveConfig();
        }
        for (MapRenderer r : new ArrayList<MapRenderer>(v.getRenderers())) {
            v.removeRenderer(r);
        }
        viewId = Compat.mapId(v);
        v.addRenderer(renderer);
        v.setScale(MapView.Scale.CLOSEST);
        Compat.tryBoolean(v, "setTrackingPosition", false);
        Compat.tryBoolean(v, "setUnlimitedTracking", false);
        Compat.tryBoolean(v, "setLocked", true);
        view = v;
        return v;
    }
}
