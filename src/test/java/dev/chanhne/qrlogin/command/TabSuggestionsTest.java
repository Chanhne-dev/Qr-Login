package dev.chanhne.qrlogin.command;

import org.junit.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.Assert.assertEquals;

public class TabSuggestionsTest {

    private static TabSuggestions.Context ctx(final boolean admin, final String... players) {
        return new TabSuggestions.Context() {
            public boolean can(String permission) {
                return admin && TabSuggestions.ADMIN_PERMISSION.equals(permission);
            }

            public List<String> onlinePlayerNames() {
                return Arrays.asList(players);
            }
        };
    }

    private static List<String> tab(boolean admin, String command, String... args) {
        return TabSuggestions.suggest(command, args, ctx(admin, "Steve", "Alex", "Stella"));
    }

    @Test
    public void playersSeeOnlyTheirOwnCommands() {
        assertEquals(Arrays.asList("help"), tab(false, "qrlogin", ""));
        assertEquals("doctor and reload are hidden from players", Collections.emptyList(), tab(false, "qrlogin", "d"));
        assertEquals(Arrays.asList("register", "list", "remove", "help"), tab(false, "passkey", ""));
        assertEquals(Arrays.asList("register", "remove"), tab(false, "passkey", "r"));
        assertEquals(Arrays.asList("all", "1", "2", "3", "4", "5"), tab(false, "passkey", "remove", ""));
        assertEquals(Arrays.asList("all"), tab(false, "passkey", "remove", "A"));
        assertEquals("nothing for /passkey register <tab>", Collections.emptyList(), tab(false, "passkey", "register", ""));
    }

    @Test
    public void staffCommandsAreNeverSuggestedWithoutPermission() {
        assertEquals(Collections.emptyList(), tab(false, "passkeyadmin", ""));
        assertEquals(Collections.emptyList(), tab(false, "passkeyadmin", "remove", ""));
    }

    @Test
    public void staffGetEveryAdminSubcommand() {
        assertEquals(Arrays.asList("help", "doctor", "reload"), tab(true, "qrlogin", ""));
        assertEquals(Arrays.asList("doctor"), tab(true, "qrlogin", "d"));
        assertEquals(Arrays.asList("list", "remove", "info", "sessions", "cancel", "stats", "audit", "help"),
                tab(true, "passkeyadmin", ""));
        assertEquals(Arrays.asList("sessions", "stats"), tab(true, "passkeyadmin", "s"));
    }

    @Test
    public void playerNamesAreSuggestedWhereATargetIsExpected() {
        for (String sub : new String[]{"list", "remove", "info", "cancel"}) {
            assertEquals(sub, Arrays.asList("Steve", "Alex", "Stella"), tab(true, "passkeyadmin", sub, ""));
        }
        assertEquals("case-insensitive prefix", Arrays.asList("Steve", "Stella"), tab(true, "passkeyadmin", "remove", "st"));
        assertEquals(Collections.emptyList(), tab(true, "passkeyadmin", "sessions", ""));
        assertEquals(Collections.emptyList(), tab(true, "passkeyadmin", "stats", ""));
    }

    @Test
    public void lastArgumentsAreSuggestedToo() {
        assertEquals(Arrays.asList("all", "1", "2", "3", "4", "5"), tab(true, "passkeyadmin", "remove", "Steve", ""));
        assertEquals(Arrays.asList("10", "20", "50"), tab(true, "passkeyadmin", "audit", ""));
        assertEquals(Arrays.asList("10"), tab(true, "passkeyadmin", "audit", "1"));
        assertEquals("nothing past the last argument", Collections.emptyList(), tab(true, "passkeyadmin", "remove", "Steve", "all", ""));
    }

    @Test
    public void unknownCommandOrNoArgumentsGiveNothing() {
        assertEquals(Collections.emptyList(), tab(true, "other", ""));
        assertEquals(Collections.emptyList(), TabSuggestions.suggest("passkey", new String[0], ctx(true)));
        assertEquals(Collections.emptyList(), TabSuggestions.suggest("passkey", null, ctx(true)));
    }
}
