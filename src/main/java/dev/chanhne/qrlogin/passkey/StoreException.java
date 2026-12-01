package dev.chanhne.qrlogin.passkey;

/** Unchecked wrapper for storage failures. */
public final class StoreException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    public StoreException(String message, Throwable cause) {
        super(message, cause);
    }
}
