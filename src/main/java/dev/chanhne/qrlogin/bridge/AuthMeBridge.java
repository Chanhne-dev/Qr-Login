package dev.chanhne.qrlogin.bridge;

import org.bukkit.entity.Player;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;

/** AuthMe (AuthMeReloaded) through its v3 API, resolved by reflection so AuthMe stays optional. */
final class AuthMeBridge implements AuthBridge {

    private final Object api;
    private final Method isAuthenticated;
    private final Method forceLogin;

    private AuthMeBridge(Object api, Method isAuthenticated, Method forceLogin) {
        this.api = api;
        this.isAuthenticated = isAuthenticated;
        this.forceLogin = forceLogin;
    }

    /** @return the bridge, or null when AuthMe's API is not available */
    static AuthMeBridge create() {
        try {
            Class<?> type = Class.forName("fr.xephi.authme.api.v3.AuthMeApi");
            Object api = type.getMethod("getInstance").invoke(null);
            if (api == null) {
                return null;
            }
            return new AuthMeBridge(api,
                    type.getMethod("isAuthenticated", Player.class),
                    type.getMethod("forceLogin", Player.class));
        } catch (ReflectiveOperationException e) {
            return null;
        } catch (LinkageError e) {
            return null;
        }
    }

    @Override
    public String name() {
        return "AuthMe";
    }

    @Override
    public boolean isAuthenticated(Player player) {
        try {
            return Boolean.TRUE.equals(isAuthenticated.invoke(api, player));
        } catch (InvocationTargetException e) {
            return false; // unknown state counts as "not logged in"
        } catch (IllegalAccessException e) {
            return false;
        }
    }

    @Override
    public void forceLogin(Player player) {
        try {
            forceLogin.invoke(api, player);
        } catch (InvocationTargetException e) {
            throw new IllegalStateException("AuthMe forceLogin failed", e.getCause());
        } catch (IllegalAccessException e) {
            throw new IllegalStateException("AuthMe forceLogin failed", e);
        }
    }
}
