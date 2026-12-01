package dev.chanhne.qrlogin.session;

import org.junit.Test;
import java.util.UUID;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

public class SessionManagerTest {

    private final SessionManager sessions = new SessionManager();

    private static String wrong(String code) {
        return "0000".equals(code) ? "1111" : "0000";
    }

    @Test
    public void tokensAreLongAndUnique() {
        AuthSession a = sessions.create(UUID.randomUUID(), "A", AuthSession.Type.LOGIN, 60000);
        AuthSession b = sessions.create(UUID.randomUUID(), "B", AuthSession.Type.LOGIN, 60000);
        assertEquals(22, a.token.length());
        assertNotEquals(a.token, b.token);
    }

    @Test
    public void loginNeedsNoCodeRegistrationDoes() {
        AuthSession login = sessions.create(UUID.randomUUID(), "A", AuthSession.Type.LOGIN, 60000);
        assertTrue(login.codeVerified);
        assertEquals(ApproveResult.Status.OK, sessions.verifyCode(login.token, "anything").status);

        AuthSession reg = sessions.create(UUID.randomUUID(), "B", AuthSession.Type.REGISTER, 60000);
        assertFalse(reg.codeVerified);
        assertEquals(ApproveResult.Status.BAD_CODE, sessions.verifyCode(reg.token, wrong(reg.code)).status);
        assertEquals(ApproveResult.Status.OK, sessions.verifyCode(reg.token, reg.code).status);
        assertEquals("right code can be repeated", ApproveResult.Status.OK, sessions.verifyCode(reg.token, reg.code).status);
    }

    @Test
    public void threeWrongCodesKillTheSession() {
        AuthSession s = sessions.create(UUID.randomUUID(), "A", AuthSession.Type.REGISTER, 60000);
        sessions.verifyCode(s.token, wrong(s.code));
        sessions.verifyCode(s.token, wrong(s.code));
        assertEquals(ApproveResult.Status.TOO_MANY_ATTEMPTS, sessions.verifyCode(s.token, wrong(s.code)).status);
        assertEquals(ApproveResult.Status.NOT_FOUND, sessions.verifyCode(s.token, s.code).status);
        assertNull(sessions.find(s.token));
    }

    @Test
    public void consumeWorksOnceAndNewSessionReplacesOldOne() {
        UUID id = UUID.randomUUID();
        AuthSession first = sessions.create(id, "A", AuthSession.Type.LOGIN, 60000);
        AuthSession second = sessions.create(id, "A", AuthSession.Type.LOGIN, 60000);
        assertNull("replaced session is gone", sessions.find(first.token));
        assertTrue(sessions.consume(second));
        assertFalse(sessions.consume(second));
        assertNull(sessions.find(second.token));
    }

    @Test
    public void expiredSessionsAreGone() throws Exception {
        AuthSession s = sessions.create(UUID.randomUUID(), "A", AuthSession.Type.LOGIN, 1);
        Thread.sleep(20);
        assertNull(sessions.find(s.token));
        assertEquals(ApproveResult.Status.NOT_FOUND, sessions.verifyCode(s.token, s.code).status);
    }

    @Test
    public void invalidatePlayerKillsTheirSession() {
        UUID id = UUID.randomUUID();
        AuthSession s = sessions.create(id, "A", AuthSession.Type.LOGIN, 60000);
        sessions.invalidatePlayer(id);
        assertNull(sessions.find(s.token));
    }
}
