package dev.chanhne.qrlogin.qrmap;

import dev.chanhne.qrlogin.libs.qrcodegen.QrCode;

import org.bukkit.map.MapPalette;
import java.awt.Color;
import java.util.Arrays;

/**
 * Encodes text into a 128x128 array of map palette bytes (row-major).
 * Pure computation, safe to call from any thread.
 */
public final class QrBitmap {

    public static final int MAP_SIZE = 128;
    /** Quiet zone in modules (spec says 4, 2 scans fine on phones and gives a larger scale). */
    private static final int QUIET_ZONE = 2;
    /** Below 2 px per module a phone camera struggles with an in-game screen. */
    private static final int MIN_SCALE = 2;

    private QrBitmap() {
    }

    /**
     * @throws IllegalArgumentException if the text does not fit a map at a scannable size
     */
    @SuppressWarnings("deprecation")
    public static byte[] encode(String text) {
        QrCode qr = QrCode.encodeText(text, QrCode.Ecc.MEDIUM); // throws if > version 40

        int modules = qr.size;
        int total = modules + QUIET_ZONE * 2;
        int scale = MAP_SIZE / total;
        if (scale < MIN_SCALE) {
            throw new IllegalArgumentException("Payload too long for a map QR (" + modules + " modules)");
        }

        int offset = (MAP_SIZE - total * scale) / 2;
        byte white = MapPalette.matchColor(new Color(255, 255, 255));
        byte black = MapPalette.matchColor(new Color(0, 0, 0));

        byte[] pixels = new byte[MAP_SIZE * MAP_SIZE];
        Arrays.fill(pixels, white);

        for (int my = 0; my < modules; my++) {
            for (int mx = 0; mx < modules; mx++) {
                if (!qr.getModule(mx, my)) {
                    continue;
                }
                int px = offset + (mx + QUIET_ZONE) * scale;
                int py = offset + (my + QUIET_ZONE) * scale;
                for (int dy = 0; dy < scale; dy++) {
                    int row = (py + dy) * MAP_SIZE;
                    for (int dx = 0; dx < scale; dx++) {
                        pixels[row + px + dx] = black;
                    }
                }
            }
        }
        return pixels;
    }
}
