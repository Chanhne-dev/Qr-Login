package dev.chanhne.qrlogin.session;

import java.util.UUID;

/**
 * The server side of a ceremony, implemented on top of Bukkit by LoginFlow.
 * Called from web threads: implementations hop to the player's own thread.
 */
public interface PlayerGateway {

    /** True when the player is online and logged in with the server's login plugin. May block briefly. */
    boolean isLoggedIn(UUID uuid);

    /** A valid passkey signature was verified: log the player in. */
    void completeLogin(UUID uuid);

    /** A new passkey was verified and stored. */
    void completeRegistration(UUID uuid, String label);
}
