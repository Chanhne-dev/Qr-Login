package dev.chanhne.qrlogin.session;

public final class ApproveResult {

    public enum Status { OK, BAD_CODE, TOO_MANY_ATTEMPTS, EXPIRED, NOT_FOUND }

    public final Status status;
    /** Only set when status == OK. */
    public final AuthSession session;

    ApproveResult(Status status, AuthSession session) {
        this.status = status;
        this.session = session;
    }
}
