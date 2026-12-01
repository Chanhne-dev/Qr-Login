package dev.chanhne.qrlogin.qrmap;

import org.bukkit.entity.Player;
import org.bukkit.map.MapCanvas;
import org.bukkit.map.MapRenderer;
import org.bukkit.map.MapView;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * One shared renderer for one shared MapView. Contextual = each viewer
 * gets a canvas of their own, so every player sees only their own QR.
 */
public final class QrMapRenderer extends MapRenderer {

    private final Map<UUID, byte[]> frames = new ConcurrentHashMap<UUID, byte[]>();

    public QrMapRenderer() {
        super(true);
    }

    public void setFrame(UUID uuid, byte[] pixels) {
        frames.put(uuid, pixels);
    }

    public void removeFrame(UUID uuid) {
        frames.remove(uuid);
    }

    public void clear() {
        frames.clear();
    }

    @Override
    @SuppressWarnings("deprecation")
    public void render(MapView map, MapCanvas canvas, Player player) {
        byte[] frame = frames.get(player.getUniqueId());
        if (frame == null) {
            return;
        }
        for (int y = 0; y < QrBitmap.MAP_SIZE; y++) {
            int row = y * QrBitmap.MAP_SIZE;
            for (int x = 0; x < QrBitmap.MAP_SIZE; x++) {
                canvas.setPixel(x, y, frame[row + x]);
            }
        }
    }
}
