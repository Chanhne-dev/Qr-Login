package dev.chanhne.qrlogin.compat;

import net.md_5.bungee.api.chat.BaseComponent;
import net.md_5.bungee.api.chat.ClickEvent;
import net.md_5.bungee.api.chat.TextComponent;
import org.bukkit.entity.Player;

/**
 * Clickable chat text through the Spigot chat API. Kept in its own class: on a server without that
 * API loading it fails with a LinkageError, which the caller catches to fall back to plain text.
 */
public final class ChatLinks {

    private ChatLinks() {
    }

    public static void send(Player player, String legacyText, String url) {
        BaseComponent[] parts = TextComponent.fromLegacyText(legacyText);
        ClickEvent open = new ClickEvent(ClickEvent.Action.OPEN_URL, url);
        for (BaseComponent part : parts) {
            part.setClickEvent(open);
        }
        player.spigot().sendMessage(parts);
    }
}
