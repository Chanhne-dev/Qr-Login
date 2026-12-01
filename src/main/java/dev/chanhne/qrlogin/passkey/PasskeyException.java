package dev.chanhne.qrlogin.passkey;

/** A passkey operation was refused. {@link #reason} lets callers pick a localised message. */
public final class PasskeyException extends Exception {

    private static final long serialVersionUID = 1L;

    public enum Reason { NO_PASSKEY, LIMIT, DUPLICATE, REJECTED, NOT_LOGGED_IN, OTHER }

    public final Reason reason;

    public PasskeyException(Reason reason, String message) {
        super(message);
        this.reason = reason;
    }

    public PasskeyException(Reason reason, String message, Throwable cause) {
        super(message, cause);
        this.reason = reason;
    }
}
