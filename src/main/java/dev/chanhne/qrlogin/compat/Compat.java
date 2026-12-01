package dev.chanhne.qrlogin.compat;

import org.bukkit.Bukkit;
import org.bukkit.Material;
import org.bukkit.command.CommandSender;
import org.bukkit.entity.Player;
import org.bukkit.inventory.ItemStack;
import org.bukkit.inventory.meta.ItemMeta;
import org.bukkit.map.MapView;
import org.bukkit.plugin.Plugin;
import java.lang.reflect.Method;
import java.util.function.Consumer;

/**
 * Everything that differs between Minecraft versions (1.8 .. 1.21+) lives here,
 * accessed through reflection so the single jar links on every server.
 */
public final class Compat {

    /** FILLED_MAP on 1.13+, MAP (which is the filled map) on 1.8-1.12. */
    public static final Material MAP_TYPE = resolveMapType();

    /** MapMeta#setMapView(MapView), present on 1.14+, null before that. */
    private static final Method SET_MAP_VIEW = resolveSetMapView();

    private static final Class<?> MAP_META = classOrNull("org.bukkit.inventory.meta.MapMeta");
    /** MapMeta#hasMapView() / #getMapView(), present on 1.14+. */
    private static final Method HAS_MAP_VIEW = methodOrNull(MAP_META, "hasMapView");
    private static final Method GET_MAP_VIEW = methodOrNull(MAP_META, "getMapView");

    private static final boolean FOLIA = classExists("io.papermc.paper.threadedregions.RegionizedServer");

    private Compat() {
    }

    // ---------------------------------------------------------------- map ids

    public static int mapId(MapView view) {
        try {
            // returns short on <=1.12, int on 1.13+ -> read as Number
            Number n = (Number) MapView.class.getMethod("getId").invoke(view);
            return n.intValue();
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException("Cannot read map id", e);
        }
    }

    public static MapView getMap(int id) {
        try {
            Method m;
            try {
                m = Bukkit.class.getMethod("getMap", int.class);          // 1.13+
                return (MapView) m.invoke(null, id);
            } catch (NoSuchMethodException e) {
                m = Bukkit.class.getMethod("getMap", short.class);        // <= 1.12
                return (MapView) m.invoke(null, (short) id);
            }
        } catch (ReflectiveOperationException e) {
            return null;
        }
    }

    /** Best-effort calls for MapView options that do not exist on every version. */
    public static void tryBoolean(MapView view, String method, boolean value) {
        try {
            view.getClass(); // NPE guard
            MapView.class.getMethod(method, boolean.class).invoke(view, value);
        } catch (Throwable ignored) {
            // option not available on this version
        }
    }

    // ------------------------------------------------------------------- item

    /**
     * Map id of a filled map item, or -1 when the item is not a map. Works on every version:
     * MapMeta#getMapView on 1.14+, the damage value before that.
     */
    public static int mapIdOf(ItemStack item) {
        if (item == null || item.getType() != MAP_TYPE) {
            return -1;
        }
        if (HAS_MAP_VIEW != null && GET_MAP_VIEW != null) {
            if (!item.hasItemMeta()) {
                return -1;
            }
            ItemMeta meta = item.getItemMeta();
            if (!MAP_META.isInstance(meta)) {
                return -1;
            }
            try {
                if (!Boolean.TRUE.equals(HAS_MAP_VIEW.invoke(meta))) {
                    return -1;
                }
                MapView view = (MapView) GET_MAP_VIEW.invoke(meta);
                return view == null ? -1 : mapId(view);
            } catch (ReflectiveOperationException e) {
                return -1;
            } catch (RuntimeException e) {
                return -1;
            }
        }
        return item.getDurability();
    }

    public static ItemStack newMapItem(MapView view) {
        if (SET_MAP_VIEW != null) {
            ItemStack item = new ItemStack(MAP_TYPE, 1);
            ItemMeta meta = item.getItemMeta();
            try {
                SET_MAP_VIEW.invoke(meta, view);
            } catch (ReflectiveOperationException e) {
                throw new IllegalStateException("MapMeta#setMapView failed", e);
            }
            item.setItemMeta(meta);
            return item;
        }
        // 1.8 - 1.13.x: the map id is stored in the item's damage value
        return new ItemStack(MAP_TYPE, 1, (short) mapId(view));
    }

    // -------------------------------------------------------------- scheduling


    /** Run {@code task} on the player's own thread after {@code ticks} (Folia-safe). */
    public static void runLaterForPlayer(Plugin plugin, Player player, Runnable task, long ticks) {
        long delay = Math.max(1L, ticks);
        if (FOLIA) {
            try {
                Object scheduler = Class.forName("org.bukkit.entity.Entity").getMethod("getScheduler").invoke(player);
                Class<?> schedulerType = Class.forName("io.papermc.paper.threadedregions.scheduler.EntityScheduler");
                Method run = schedulerType.getMethod("runDelayed",
                        Plugin.class, Consumer.class, Runnable.class, long.class);
                Consumer<Object> consumer = t -> task.run();
                run.invoke(scheduler, plugin, consumer, null, delay);
                return;
            } catch (ReflectiveOperationException e) {
                throw new IllegalStateException("Folia EntityScheduler unavailable", e);
            }
        }
        Bukkit.getScheduler().runTaskLater(plugin, task, delay);
    }

    /** Sends {@code text} to the sender from any thread (a player's messages go through that player's thread). */
    public static void reply(final Plugin plugin, CommandSender sender, final String text) {
        if (sender instanceof Player) {
            final Player player = (Player) sender;
            runLaterForPlayer(plugin, player, new Runnable() {
                @Override
                public void run() {
                    player.sendMessage(text);
                }
            }, 1L);
        } else {
            sender.sendMessage(text);
        }
    }

    // ----------------------------------------------------------------- helpers

    private static Material resolveMapType() {
        Material m = Material.matchMaterial("FILLED_MAP");
        if (m == null) {
            m = Material.matchMaterial("MAP");
        }
        return m;
    }

    private static Method resolveSetMapView() {
        try {
            Class<?> mapMeta = Class.forName("org.bukkit.inventory.meta.MapMeta");
            return mapMeta.getMethod("setMapView", MapView.class);
        } catch (ReflectiveOperationException e) {
            return null;
        }
    }

    private static Class<?> classOrNull(String name) {
        try {
            return Class.forName(name);
        } catch (ClassNotFoundException e) {
            return null;
        }
    }

    private static Method methodOrNull(Class<?> type, String name) {
        if (type == null) {
            return null;
        }
        try {
            return type.getMethod(name);
        } catch (NoSuchMethodException e) {
            return null;
        }
    }

    public static boolean classExists(String name) {
        try {
            Class.forName(name);
            return true;
        } catch (ClassNotFoundException e) {
            return false;
        }
    }
}
