package dev.chanhne.qrlogin.bridge;

import org.bukkit.entity.Player;

/**
 * Link to the server's existing login plugin. QrLogin never decides on its own that
 * somebody owns an account: registration needs {@link #isAuthenticated} and a
 * successful passkey assertion is turned into a login through {@link #forceLogin}.
 */
public interface AuthBridge {

    String name();

    /** True when the player has already logged in with the other plugin. */
    boolean isAuthenticated(Player player);

    /** Logs the player in. Call on the player's own thread. */
    void forceLogin(Player player);
}
