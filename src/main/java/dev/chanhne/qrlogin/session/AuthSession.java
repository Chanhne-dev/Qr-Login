package dev.chanhne.qrlogin.session;

import java.util.UUID;

/**
 * One pending QR attempt. Mutable state is guarded by synchronizing on the session
 * and is only touched by {@link SessionManager} and {@link LoginCoordinator}.
 */
public final class AuthSession {

    public enum Type { LOGIN, REGISTER }

    public final String token;
    public final String code;
    public final UUID uuid;
    public final String playerName;
    public final Type type;
    public final long expiresAt;

    int failedCodes;
    boolean codeVerified;
    boolean consumed;
    int begins;
    int failedFinishes;
    Object ceremony; // PasskeyService.Registration or PasskeyService.Assertion

    AuthSession(String token, String code, UUID uuid, String playerName, Type type, long expiresAt) {
        this.token = token;
        this.code = code;
        this.uuid = uuid;
        this.playerName = playerName;
        this.type = type;
        this.expiresAt = expiresAt;
    }

    public boolean isExpired() {
        return System.currentTimeMillis() >= expiresAt;
    }
}
