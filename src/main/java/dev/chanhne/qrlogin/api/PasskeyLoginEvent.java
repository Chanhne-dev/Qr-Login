package dev.chanhne.qrlogin.api;

import org.bukkit.entity.Player;
import org.bukkit.event.Event;
import org.bukkit.event.HandlerList;

/** Fired on the player's thread after a player logged in with a passkey. */
public final class PasskeyLoginEvent extends Event {

    private static final HandlerList HANDLERS = new HandlerList();

    private final Player player;

    public PasskeyLoginEvent(Player player) {
        this.player = player;
    }

    public Player getPlayer() {
        return player;
    }

    @Override
    public HandlerList getHandlers() {
        return HANDLERS;
    }

    public static HandlerList getHandlerList() {
        return HANDLERS;
    }
}
