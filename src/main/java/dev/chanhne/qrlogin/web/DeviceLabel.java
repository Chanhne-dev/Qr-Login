package dev.chanhne.qrlogin.web;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Names a new passkey after the device that created it, from the browser's User-Agent
 * ("iPhone (Safari)", "Android Pixel 7 (Chrome)", "Windows (Edge)"). Players do not type a name.
 * The User-Agent is self-reported by the browser: the result is a display label, not a security attribute.
 */
public final class DeviceLabel {

    public static final String UNKNOWN = "Unknown device";
    private static final int MAX_LENGTH = 64;
    private static final Pattern ANDROID_MODEL = Pattern.compile("Android[ /][\\d.]+;\\s*([^;)]+)");

    private DeviceLabel() {
    }

    public static String from(String userAgent) {
        if (userAgent == null || userAgent.trim().isEmpty()) {
            return UNKNOWN;
        }
        String device = device(userAgent);
        String browser = browser(userAgent);
        String label;
        if (device == null) {
            label = browser == null ? UNKNOWN : browser;
        } else {
            label = browser == null ? device : device + " (" + browser + ")";
        }
        return clean(label);
    }

    private static String device(String ua) {
        if (ua.contains("iPhone")) {
            return "iPhone";
        }
        if (ua.contains("iPad")) {
            return "iPad";
        }
        if (ua.contains("Android")) {
            Matcher m = ANDROID_MODEL.matcher(ua);
            if (m.find()) {
                String model = m.group(1).trim();
                int build = model.indexOf(" Build");
                if (build > 0) {
                    model = model.substring(0, build).trim();
                }
                // Chrome's reduced User-Agent says "K" instead of the model
                if (model.length() >= 3 && !model.startsWith("Linux") && !model.startsWith("U")) {
                    return "Android " + model;
                }
            }
            return "Android";
        }
        if (ua.contains("Windows")) {
            return "Windows";
        }
        if (ua.contains("CrOS")) {
            return "Chromebook";
        }
        if (ua.contains("Macintosh") || ua.contains("Mac OS X")) {
            return "Mac";
        }
        if (ua.contains("Linux") || ua.contains("X11")) {
            return "Linux";
        }
        return null;
    }

    private static String browser(String ua) {
        if (ua.contains("EdgA/") || ua.contains("EdgiOS/") || ua.contains("Edg/")) {
            return "Edge";
        }
        if (ua.contains("OPR/") || ua.contains("Opera")) {
            return "Opera";
        }
        if (ua.contains("SamsungBrowser")) {
            return "Samsung Internet";
        }
        if (ua.contains("FxiOS") || ua.contains("Firefox")) {
            return "Firefox";
        }
        if (ua.contains("CriOS") || ua.contains("Chrome")) {
            return "Chrome";
        }
        if (ua.contains("Safari")) {
            return "Safari";
        }
        return null;
    }

    /** Letters, digits and a few separators only, at most 64 characters. */
    private static String clean(String s) {
        String out = s.replaceAll("[^\\p{L}\\p{N} ._()+\\-/]", "").replaceAll("\\s+", " ").trim();
        if (out.length() > MAX_LENGTH) {
            out = out.substring(0, MAX_LENGTH).trim();
        }
        return out.isEmpty() ? UNKNOWN : out;
    }
}
