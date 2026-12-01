package dev.chanhne.qrlogin.api;

import dev.chanhne.qrlogin.passkey.PasskeyService;

import java.util.UUID;

/** Small read-only API for other plugins. Both methods query the database: do not call them on the main thread. */
public final class QrLoginAPI {

    private static volatile PasskeyService service;

    private QrLoginAPI() {
    }

    public static void init(PasskeyService passkeys) {
        service = passkeys;
    }

    /** True when QR login is running (configured, login plugin found, database open). */
    public static boolean isAvailable() {
        return service != null;
    }

    public static boolean hasPasskey(UUID uuid) {
        PasskeyService s = service;
        return s != null && s.hasPasskey(uuid);
    }

    public static int passkeyCount(UUID uuid) {
        PasskeyService s = service;
        return s == null ? 0 : s.countFor(uuid);
    }
}
