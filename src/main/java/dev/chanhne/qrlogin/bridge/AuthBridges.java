package dev.chanhne.qrlogin.bridge;

import org.bukkit.Bukkit;

/** Finds the login plugin installed on this server. Add further adapters here. */
public final class AuthBridges {

    private AuthBridges() {
    }

    /** @return a bridge to the installed login plugin, or null when none is supported */
    public static AuthBridge detect() {
        if (Bukkit.getPluginManager().getPlugin("AuthMe") != null) {
            return AuthMeBridge.create();
        }
        return null;
    }
}
