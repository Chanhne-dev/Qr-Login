package dev.chanhne.qrlogin.session;

import dev.chanhne.qrlogin.audit.Audit;
import dev.chanhne.qrlogin.passkey.PasskeyException;
import dev.chanhne.qrlogin.passkey.PasskeyService;

import java.util.UUID;

/**
 * The login / registration state machine. No Bukkit types.
 * <pre>
 *   session (QR) -> [REGISTER only: verifyCode] -> begin (options) -> finish (signed response)
 * </pre>
 * LOGIN needs a passkey registered to the player's UUID (no code: the passkey is the proof).
 * REGISTER also needs the code shown in game, and the player to be logged
 * in with the existing login plugin, checked when the ceremony starts and again when it finishes.
 */
public final class LoginCoordinator implements WebHandler {

    static final int MAX_BEGINS = 5;
    static final int MAX_FAILED_FINISHES = 3;

    private final PasskeyService passkeys;
    private final SessionManager sessions;
    private final PlayerGateway gateway;
    private final long ttlMillis;
    private final Audit audit;

    public LoginCoordinator(PasskeyService passkeys, SessionManager sessions, PlayerGateway gateway,
                            long ttlMillis, Audit audit) {
        this.passkeys = passkeys;
        this.sessions = sessions;
        this.gateway = gateway;
        this.ttlMillis = ttlMillis;
        this.audit = audit == null ? Audit.NONE : audit;
    }

    /** @return the session, or null when the account has no passkey (use the password instead) */
    public AuthSession startLogin(UUID uuid, String playerName) {
        if (!passkeys.hasPasskey(uuid)) {
            return null;
        }
        return openLoginSession(uuid, playerName);
    }

    /** Session for an account the caller already verified (off-thread) to have a passkey. No database access. */
    public AuthSession openLoginSession(UUID uuid, String playerName) {
        return sessions.create(uuid, playerName, AuthSession.Type.LOGIN, ttlMillis);
    }

    /**
     * @param loggedIn the caller's own check (on the player's thread) that the player is logged in now
     * @throws PasskeyException when not logged in or the passkey limit is reached
     */
    public AuthSession startRegister(UUID uuid, String playerName, boolean loggedIn) throws PasskeyException {
        if (!loggedIn) {
            throw new PasskeyException(PasskeyException.Reason.NOT_LOGGED_IN, "Log in first");
        }
        if (passkeys.countFor(uuid) >= PasskeyService.MAX_CREDENTIALS_PER_ACCOUNT) {
            throw new PasskeyException(PasskeyException.Reason.LIMIT,
                    "Passkey limit reached (" + PasskeyService.MAX_CREDENTIALS_PER_ACCOUNT + ")");
        }
        return openRegisterSession(uuid, playerName);
    }

    /** Session for a player the caller already verified (logged in, below the limit). No database access. */
    public AuthSession openRegisterSession(UUID uuid, String playerName) {
        return sessions.create(uuid, playerName, AuthSession.Type.REGISTER, ttlMillis);
    }

    /** Language key for a refusal reason. */
    public static String keyFor(PasskeyException.Reason reason) {
        switch (reason) {
            case LIMIT: return "limit";
            case NO_PASSKEY: return "no-passkey";
            case NOT_LOGGED_IN: return "not-logged-in";
            case DUPLICATE: return "duplicate";
            default: return "rejected";
        }
    }

    // ------------------------------------------------------------- WebHandler

    @Override
    public AuthSession find(String token) {
        return sessions.find(token);
    }

    @Override
    public ApproveResult verifyCode(String token, String code) {
        AuthSession s = sessions.find(token);
        ApproveResult r = sessions.verifyCode(token, code);
        if (r.status == ApproveResult.Status.TOO_MANY_ATTEMPTS && s != null) {
            audit.event(Audit.Type.SUSPICIOUS, s.uuid, s.playerName, "too many wrong codes (" + s.type + ")");
        }
        return r;
    }

    @Override
    public StepResult begin(String token) {
        AuthSession s = sessions.find(token);
        if (s == null) {
            return StepResult.error(410, "expired");
        }
        synchronized (s) {
            if (!s.codeVerified) {
                return StepResult.error(403, "code-first");
            }
            if (s.begins >= MAX_BEGINS) {
                sessions.invalidate(s);
                audit.event(Audit.Type.SUSPICIOUS, s.uuid, s.playerName, "too many passkey attempts (" + s.type + ")");
                return StepResult.error(429, "too-many-attempts");
            }
            s.begins++;
        }
        try {
            if (s.type == AuthSession.Type.REGISTER) {
                if (!gateway.isLoggedIn(s.uuid)) {
                    audit.event(Audit.Type.REGISTER_FAILED, s.uuid, s.playerName, "player is not logged in (start)");
                    return StepResult.error(403, "not-logged-in");
                }
                PasskeyService.Registration r = passkeys.startRegistration(s.uuid, s.playerName);
                synchronized (s) {
                    s.ceremony = r;
                }
                return StepResult.ok(r.json);
            }
            PasskeyService.Assertion a = passkeys.startAssertion(s.uuid);
            synchronized (s) {
                s.ceremony = a;
            }
            return StepResult.ok(a.json);
        } catch (PasskeyException e) {
            return StepResult.error(400, keyFor(e.reason));
        }
    }

    @Override
    public StepResult finish(String token, String credentialJson, String label) {
        AuthSession s = sessions.find(token);
        if (s == null) {
            return StepResult.error(410, "expired");
        }
        Object ceremony;
        synchronized (s) {
            if (!s.codeVerified) {
                return StepResult.error(403, "code-first");
            }
            ceremony = s.ceremony;
            s.ceremony = null; // one response per ceremony, whatever the outcome
        }
        if (ceremony == null) {
            return StepResult.error(400, "no-pending");
        }

        if (s.type == AuthSession.Type.LOGIN) {
            boolean ok = passkeys.finishAssertion((PasskeyService.Assertion) ceremony, credentialJson);
            if (!ok) {
                audit.event(Audit.Type.LOGIN_FAILED, s.uuid, s.playerName, "passkey not accepted");
                return failedFinish(s, "not-accepted");
            }
            if (!sessions.consume(s)) {
                return StepResult.error(410, "expired");
            }
            gateway.completeLogin(s.uuid);
            audit.event(Audit.Type.LOGIN_OK, s.uuid, s.playerName, "passkey");
            return StepResult.done("signed-in");
        }

        // REGISTER: the player must still be logged in right now
        if (!gateway.isLoggedIn(s.uuid)) {
            audit.event(Audit.Type.REGISTER_FAILED, s.uuid, s.playerName, "player is not logged in");
            return StepResult.error(403, "not-logged-in");
        }
        try {
            passkeys.finishRegistration((PasskeyService.Registration) ceremony, credentialJson, label);
        } catch (PasskeyException e) {
            audit.event(Audit.Type.REGISTER_FAILED, s.uuid, s.playerName, e.getMessage());
            return failedFinish(s, keyFor(e.reason));
        }
        if (!sessions.consume(s)) {
            return StepResult.error(410, "expired");
        }
        gateway.completeRegistration(s.uuid, label);
        audit.event(Audit.Type.REGISTER_OK, s.uuid, s.playerName,
                "label=" + (label == null || label.isEmpty() ? "(none)" : label));
        return StepResult.done("registered");
    }

    private StepResult failedFinish(AuthSession s, String key) {
        boolean dead;
        synchronized (s) {
            s.failedFinishes++;
            dead = s.failedFinishes >= MAX_FAILED_FINISHES;
        }
        if (dead) {
            sessions.invalidate(s);
            audit.event(Audit.Type.SUSPICIOUS, s.uuid, s.playerName, "too many failed attempts (" + s.type + ")");
            return StepResult.error(403, "too-many-failed");
        }
        return StepResult.error(400, key);
    }
}
