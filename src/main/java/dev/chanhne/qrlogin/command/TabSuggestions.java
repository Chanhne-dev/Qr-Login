package dev.chanhne.qrlogin.command;

import dev.chanhne.qrlogin.passkey.PasskeyService;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/**
 * Tab completion for /qrlogin, /passkey and /passkeyadmin. No Bukkit types: the plugin supplies the
 * sender's permissions and the online players through {@link Context}.
 */
public final class TabSuggestions {

    public static final String ADMIN_PERMISSION = "qrlogin.admin";

    public interface Context {

        boolean can(String permission);

        List<String> onlinePlayerNames();
    }

    private static final List<String> PASSKEY = Arrays.asList("register", "list", "remove", "help");
    private static final List<String> ADMIN = Arrays.asList("list", "remove", "info", "sessions", "cancel", "stats", "audit", "help");
    private static final List<String> TARGET_COMMANDS = Arrays.asList("list", "remove", "info", "cancel");
    private static final List<String> AUDIT_LINES = Arrays.asList("10", "20", "50");

    private TabSuggestions() {
    }

    /** @param args what the player typed after the command; the last element is the word being completed */
    public static List<String> suggest(String command, String[] args, Context ctx) {
        if (args == null || args.length == 0) {
            return Collections.emptyList();
        }
        int at = args.length - 1;
        String current = args[at].toLowerCase(Locale.ROOT);
        String first = args[0].toLowerCase(Locale.ROOT);
        List<String> options = Collections.emptyList();

        String name = command.toLowerCase(Locale.ROOT);
        if (name.equals("qrlogin")) {
            if (at == 0) {
                options = ctx.can(ADMIN_PERMISSION) ? Arrays.asList("help", "doctor", "reload") : Arrays.asList("help");
            }
        } else if (name.equals("passkey")) {
            if (at == 0) {
                options = PASSKEY;
            } else if (at == 1 && first.equals("remove")) {
                options = removeChoices();
            }
        } else if (name.equals("passkeyadmin") && ctx.can(ADMIN_PERMISSION)) {
            if (at == 0) {
                options = ADMIN;
            } else if (at == 1 && TARGET_COMMANDS.contains(first)) {
                options = ctx.onlinePlayerNames();
            } else if (at == 1 && first.equals("audit")) {
                options = AUDIT_LINES;
            } else if (at == 2 && first.equals("remove")) {
                options = removeChoices();
            }
        }

        List<String> out = new ArrayList<String>();
        for (String option : options) {
            if (option.toLowerCase(Locale.ROOT).startsWith(current)) {
                out.add(option);
            }
        }
        return out;
    }

    /** "all" or the number of one passkey from /passkey list. */
    private static List<String> removeChoices() {
        List<String> out = new ArrayList<String>();
        out.add("all");
        for (int i = 1; i <= PasskeyService.MAX_CREDENTIALS_PER_ACCOUNT; i++) {
            out.add(String.valueOf(i));
        }
        return out;
    }
}
