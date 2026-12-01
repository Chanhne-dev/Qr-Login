package dev.chanhne.qrlogin.session;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Iterator;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * In-memory QR sessions: random single-use token, short TTL. Registration sessions also carry a
 * 4-digit code shown in game, with limited wrong-code attempts. Thread-safe (called from the web threads).
 */
public final class SessionManager {

    static final int MAX_FAILED_CODES = 3;

    private final Map<String, AuthSession> byToken = new ConcurrentHashMap<String, AuthSession>();
    private final Map<UUID, String> tokenByPlayer = new ConcurrentHashMap<UUID, String>();
    private final SecureRandom random = new SecureRandom();

    /** Creates a session; any earlier session of the same player is invalidated. */
    public AuthSession create(UUID uuid, String playerName, AuthSession.Type type, long ttlMillis) {
        purgeExpired();
        invalidatePlayer(uuid);

        byte[] raw = new byte[16];
        random.nextBytes(raw);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(raw); // 22 chars
        String code = String.format("%04d", random.nextInt(10000));

        AuthSession s = new AuthSession(token, code, uuid, playerName, type,
                System.currentTimeMillis() + ttlMillis);
        if (type == AuthSession.Type.LOGIN) {
            s.codeVerified = true; // login needs only the passkey; the code is for registration
        }
        byToken.put(token, s);
        tokenByPlayer.put(uuid, token);
        return s;
    }

    /** Live session (known, not expired, not used), or null. */
    public AuthSession find(String token) {
        AuthSession s = byToken.get(token);
        if (s == null) {
            return null;
        }
        if (s.isExpired() || s.consumed) {
            remove(s);
            return null;
        }
        return s;
    }

    /**
     * Checks the code typed on the phone. OK only unlocks the passkey step: it does not
     * log anybody in. Repeating the call with the right code stays OK.
     */
    public ApproveResult verifyCode(String token, String submittedCode) {
        AuthSession s = byToken.get(token);
        if (s == null) {
            return new ApproveResult(ApproveResult.Status.NOT_FOUND, null);
        }
        synchronized (s) {
            if (s.consumed) {
                return new ApproveResult(ApproveResult.Status.NOT_FOUND, null);
            }
            if (s.isExpired()) {
                remove(s);
                return new ApproveResult(ApproveResult.Status.EXPIRED, null);
            }
            if (s.type == AuthSession.Type.LOGIN) {
                s.codeVerified = true;
                return new ApproveResult(ApproveResult.Status.OK, s);
            }
            if (!constantTimeEquals(s.code, submittedCode)) {
                s.failedCodes++;
                if (s.failedCodes >= MAX_FAILED_CODES) {
                    s.consumed = true;
                    remove(s);
                    return new ApproveResult(ApproveResult.Status.TOO_MANY_ATTEMPTS, null);
                }
                return new ApproveResult(ApproveResult.Status.BAD_CODE, null);
            }
            s.codeVerified = true;
            return new ApproveResult(ApproveResult.Status.OK, s);
        }
    }

    /** Marks the session used. @return false if somebody else already used or removed it */
    public boolean consume(AuthSession s) {
        synchronized (s) {
            if (s.consumed || s.isExpired()) {
                return false;
            }
            s.consumed = true;
        }
        remove(s);
        return true;
    }

    public void invalidate(AuthSession s) {
        synchronized (s) {
            s.consumed = true;
        }
        remove(s);
    }

    public void invalidatePlayer(UUID uuid) {
        String token = tokenByPlayer.remove(uuid);
        if (token != null) {
            AuthSession s = byToken.remove(token);
            if (s != null) {
                synchronized (s) {
                    s.consumed = true;
                }
            }
        }
    }

    private void remove(AuthSession s) {
        byToken.remove(s.token);
        tokenByPlayer.remove(s.uuid, s.token);
    }

    private void purgeExpired() {
        Iterator<AuthSession> it = byToken.values().iterator();
        while (it.hasNext()) {
            AuthSession s = it.next();
            if (s.isExpired()) {
                it.remove();
                tokenByPlayer.remove(s.uuid, s.token);
            }
        }
    }

    private static boolean constantTimeEquals(String a, String b) {
        if (a == null || b == null) {
            return false;
        }
        return MessageDigest.isEqual(a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8));
    }
}
