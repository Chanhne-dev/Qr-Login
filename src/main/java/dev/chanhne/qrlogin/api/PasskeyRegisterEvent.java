package dev.chanhne.qrlogin.api;

import org.bukkit.entity.Player;
import org.bukkit.event.Event;
import org.bukkit.event.HandlerList;

/** Fired on the player's thread after a player added a passkey. */
public final class PasskeyRegisterEvent extends Event {

    private static final HandlerList HANDLERS = new HandlerList();

    private final Player player;
    private final String label;

    public PasskeyRegisterEvent(Player player, String label) {
        this.player = player;
        this.label = label == null ? "" : label;
    }

    public Player getPlayer() {
        return player;
    }

    /** Device name the player typed, possibly empty. */
    public String getLabel() {
        return label;
    }

    @Override
    public HandlerList getHandlers() {
        return HANDLERS;
    }

    public static HandlerList getHandlerList() {
        return HANDLERS;
    }
}
