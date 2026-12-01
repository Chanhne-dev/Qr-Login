package dev.chanhne.qrlogin.compat;

import java.lang.reflect.Method;
import java.util.UUID;

/** Detects Bedrock players joined through Geyser + Floodgate. Everything is optional and reflective. */
public final class FloodgateHook {

    private static final Method IS_FLOODGATE_PLAYER;
    private static final Method GET_INSTANCE;

    static {
        Method instance = null;
        Method check = null;
        try {
            Class<?> api = Class.forName("org.geysermc.floodgate.api.FloodgateApi");
            instance = api.getMethod("getInstance");
            check = api.getMethod("isFloodgatePlayer", UUID.class);
        } catch (ReflectiveOperationException | LinkageError e) {
            // Floodgate is not installed
        }
        GET_INSTANCE = instance;
        IS_FLOODGATE_PLAYER = check;
    }

    private FloodgateHook() {
    }

    public static boolean isBedrock(UUID uuid) {
        if (GET_INSTANCE == null || IS_FLOODGATE_PLAYER == null) {
            return false;
        }
        try {
            Object api = GET_INSTANCE.invoke(null);
            return api != null && Boolean.TRUE.equals(IS_FLOODGATE_PLAYER.invoke(api, uuid));
        } catch (ReflectiveOperationException | RuntimeException e) {
            return false;
        }
    }
}
