package dev.chanhne.qrlogin.session;

/**
 * Outcome of a ceremony step. Messages are language keys ({@code web.step.<key>}); the web layer
 * turns them into text in the configured language.
 */
public final class StepResult {

    public final int status;
    public final boolean ok;
    /** WebAuthn options JSON (only for a successful begin), otherwise null. */
    public final String json;
    /** Message key, or null when {@link #json} is the body. */
    public final String key;

    private StepResult(int status, boolean ok, String json, String key) {
        this.status = status;
        this.ok = ok;
        this.json = json;
        this.key = key;
    }

    /** Success with the WebAuthn options for the browser. */
    public static StepResult ok(String optionsJson) {
        return new StepResult(200, true, optionsJson, null);
    }

    /** Success with a message key. */
    public static StepResult done(String key) {
        return new StepResult(200, true, null, key);
    }

    public static StepResult error(int status, String key) {
        return new StepResult(status, false, null, key);
    }
}
