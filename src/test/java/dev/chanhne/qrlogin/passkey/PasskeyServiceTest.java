package dev.chanhne.qrlogin.passkey;

import dev.chanhne.qrlogin.audit.Audit;
import dev.chanhne.qrlogin.testutil.SoftAuthenticator;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.AfterClass;
import org.junit.BeforeClass;
import org.junit.Test;
import java.io.File;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.UUID;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class PasskeyServiceTest {

    static final String RP = "login.test";
    static final String ORIGIN = "https://login.test";

    static File dbFile;
    static CredentialStore store;
    static PasskeyService service;
    static final List<String> audit = Collections.synchronizedList(new ArrayList<String>());

    @BeforeClass
    public static void setUp() throws Exception {
        dbFile = File.createTempFile("passkeys", ".db");
        dbFile.delete();
        store = SqlCredentialStore.sqlite(dbFile);
        service = new PasskeyService(RP, "Test", ORIGIN, store, java.util.logging.Logger.getLogger("pk-test"),
                new Audit() {
                    @Override
                    public void event(Type type, UUID uuid, String playerName, String detail) {
                        audit.add(type + ":" + uuid);
                    }
                });
        java.util.logging.Logger.getLogger("pk-test").setLevel(java.util.logging.Level.OFF);
    }

    @AfterClass
    public static void tearDown() {
        dbFile.delete();
    }

    private static boolean registrationFails(UUID u, SoftAuthenticator a, String origin, String rpId, int flags,
                                             String challenge) throws Exception {
        PasskeyService.Registration r = service.startRegistration(u, "Steve");
        try {
            service.finishRegistration(r, a.register(r.json, origin, rpId, flags, challenge, "none"), "x");
            return false;
        } catch (PasskeyException e) {
            return true;
        }
    }

    private static void register(UUID u, SoftAuthenticator a, String label) throws Exception {
        PasskeyService.Registration r = service.startRegistration(u, "Steve");
        service.finishRegistration(r, a.register(r.json, ORIGIN, RP), label);
    }

    @Test
    public void registrationRejectsTamperedResponsesAndStoresNothing() throws Exception {
        UUID u = UUID.randomUUID();
        assertTrue("wrong origin", registrationFails(u, new SoftAuthenticator(), "https://evil.test", RP, 0x45, null));
        assertTrue("wrong rpIdHash", registrationFails(u, new SoftAuthenticator(), ORIGIN, "evil.test", 0x45, null));
        assertTrue("wrong challenge", registrationFails(u, new SoftAuthenticator(), ORIGIN, RP, 0x45,
                SoftAuthenticator.randomChallenge()));
        assertTrue("no user verification", registrationFails(u, new SoftAuthenticator(), ORIGIN, RP, 0x41, null));
        assertFalse(service.hasPasskey(u));
    }

    @Test
    public void validRegistrationIsStoredAndChallengeIsSingleUse() throws Exception {
        UUID u = UUID.randomUUID();
        SoftAuthenticator a = new SoftAuthenticator();
        PasskeyService.Registration r = service.startRegistration(u, "Steve");
        StoredCredential c = service.finishRegistration(r, a.register(r.json, ORIGIN, RP), "iPhone");
        assertEquals("iPhone", c.label);
        assertEquals(1, store.findByUuid(u).size());
        try {
            service.finishRegistration(r, a.register(r.json, ORIGIN, RP), "again");
            fail("the same challenge must not be accepted twice");
        } catch (PasskeyException e) {
            assertEquals(PasskeyException.Reason.REJECTED, e.reason);
        }
    }

    @Test
    public void sameCredentialCannotBelongToTwoAccounts() throws Exception {
        UUID steve = UUID.randomUUID();
        UUID alex = UUID.randomUUID();
        SoftAuthenticator a = new SoftAuthenticator();
        register(steve, a, "a");
        PasskeyService.Registration r = service.startRegistration(alex, "Alex");
        try {
            service.finishRegistration(r, a.register(r.json, ORIGIN, RP), "b");
            fail("duplicate credential id accepted");
        } catch (PasskeyException e) {
            assertFalse(service.hasPasskey(alex));
        }
    }

    @Test
    public void unsupportedAttestationFormatIsRejectedWithoutCrashing() throws Exception {
        UUID u = UUID.randomUUID();
        PasskeyService.Registration r = service.startRegistration(u, "Eve");
        try {
            service.finishRegistration(r, new SoftAuthenticator().register(r.json, ORIGIN, RP, 0x45, null, "android-safetynet"), "x");
            fail("accepted");
        } catch (PasskeyException e) {
            assertEquals(PasskeyException.Reason.REJECTED, e.reason);
        }
    }

    @Test
    public void validLoginIsAcceptedAndCounterPersisted() throws Exception {
        UUID u = UUID.randomUUID();
        SoftAuthenticator a = new SoftAuthenticator();
        register(u, a, "p");
        PasskeyService.Assertion as = service.startAssertion(u);
        assertTrue(service.finishAssertion(as, a.assertion(as.json, u, ORIGIN, RP, 1)));
        assertEquals(1, store.findByUuid(u).get(0).signCount);
        PasskeyService.Assertion as2 = service.startAssertion(u);
        assertTrue(service.finishAssertion(as2, a.assertion(as2.json, u, ORIGIN, RP, 2)));
        assertEquals(2, store.findByUuid(u).get(0).signCount);
    }

    private boolean loginAccepted(UUID account, String responseBuilder, SoftAuthenticator a, String origin, String rpId,
                                  int flags, long counter, String challenge, byte[] credId, UUID claimed) throws Exception {
        PasskeyService.Assertion as = service.startAssertion(account);
        return service.finishAssertion(as, a.assertion(as.json, claimed, origin, rpId, flags, counter, challenge, credId));
    }

    @Test
    public void loginRejectsEveryTamperedOrForeignResponse() throws Exception {
        UUID u = UUID.randomUUID();
        UUID other = UUID.randomUUID();
        SoftAuthenticator a = new SoftAuthenticator();
        SoftAuthenticator otherKey = new SoftAuthenticator();
        register(u, a, "mine");
        register(other, otherKey, "theirs");

        assertFalse("wrong origin", loginAccepted(u, "", a, "https://evil.test", RP, 0x05, 1, null, null, u));
        assertFalse("wrong rpIdHash", loginAccepted(u, "", a, ORIGIN, "evil.test", 0x05, 1, null, null, u));
        assertFalse("wrong challenge", loginAccepted(u, "", a, ORIGIN, RP, 0x05, 1, SoftAuthenticator.randomChallenge(), null, u));
        assertFalse("no user verification", loginAccepted(u, "", a, ORIGIN, RP, 0x01, 1, null, null, u));
        assertFalse("another key forging the credential id", loginAccepted(u, "", new SoftAuthenticator(), ORIGIN, RP, 0x05, 1,
                null, a.credentialId, u));
        assertFalse("other account's passkey", loginAccepted(u, "", otherKey, ORIGIN, RP, 0x05, 1, null, null, other));
        assertFalse("other account's passkey claiming our handle", loginAccepted(u, "", otherKey, ORIGIN, RP, 0x05, 1, null, null, u));
        assertFalse("unknown credential id", loginAccepted(u, "", a, ORIGIN, RP, 0x05, 1, null, new byte[32], u));

        PasskeyService.Assertion garbage = service.startAssertion(u);
        assertFalse("garbage", service.finishAssertion(garbage, "{not json"));

        // none of the failures damaged the account: a good login still works
        assertTrue(loginAccepted(u, "", a, ORIGIN, RP, 0x05, 1, null, null, u));
    }

    @Test
    public void replayAndCounterRegressionAreRejectedAndReported() throws Exception {
        UUID u = UUID.randomUUID();
        SoftAuthenticator a = new SoftAuthenticator();
        register(u, a, "p");
        assertTrue(loginAccepted(u, "", a, ORIGIN, RP, 0x05, 5, null, null, u));

        assertFalse("counter not increasing (cloned key)", loginAccepted(u, "", a, ORIGIN, RP, 0x05, 5, null, null, u));
        assertTrue("regression is reported as suspicious", audit.contains("SUSPICIOUS:" + u));

        PasskeyService.Assertion first = service.startAssertion(u);
        String good = a.assertion(first.json, u, ORIGIN, RP, 6);
        PasskeyService.Assertion second = service.startAssertion(u);
        assertFalse("captured response replayed on a new challenge", service.finishAssertion(second, good));
        assertTrue(service.finishAssertion(first, good));
        assertFalse("same challenge object reused", service.finishAssertion(first, good));
    }

    @Test
    public void accountsWithoutPasskeyGetNoLoginCeremony() {
        try {
            service.startAssertion(UUID.randomUUID());
            fail();
        } catch (PasskeyException e) {
            assertEquals(PasskeyException.Reason.NO_PASSKEY, e.reason);
        }
    }

    @Test
    public void limitOfFivePasskeysAndRemovalHelpers() throws Exception {
        UUID u = UUID.randomUUID();
        for (int i = 0; i < PasskeyService.MAX_CREDENTIALS_PER_ACCOUNT; i++) {
            register(u, new SoftAuthenticator(), "k" + i);
        }
        try {
            service.startRegistration(u, "M");
            fail("limit not enforced");
        } catch (PasskeyException e) {
            assertEquals(PasskeyException.Reason.LIMIT, e.reason);
        }
        assertEquals(5, service.countFor(u));

        UUID stranger = UUID.randomUUID();
        String id = service.list(u).get(0).credentialId;
        assertFalse("only the owner can remove", service.remove(stranger, id));
        assertTrue(service.remove(u, id));
        assertEquals(4, service.countFor(u));
        assertEquals(4, service.removeAll(u));
        assertFalse("cache is invalidated by removals", service.hasPasskey(u));
    }

    @Test
    public void thePhonePromptShowsThePlayersNameAndExistingPasskeysAreExcluded() throws Exception {
        UUID u = UUID.randomUUID();
        JsonNode first = new ObjectMapper().readTree(service.startRegistration(u, "Steve").json).get("publicKey");
        assertEquals("Steve", first.get("user").get("name").asText());
        assertEquals("Steve", first.get("user").get("displayName").asText());
        assertTrue("nothing to exclude yet", !first.has("excludeCredentials") || first.get("excludeCredentials").size() == 0);

        SoftAuthenticator a = new SoftAuthenticator();
        register(u, a, "phone");
        JsonNode second = new ObjectMapper().readTree(service.startRegistration(u, "Steve").json).get("publicKey");
        assertEquals("Steve", second.get("user").get("name").asText());
        assertEquals(1, second.get("excludeCredentials").size());
        assertEquals(SoftAuthenticator.b64(a.credentialId), second.get("excludeCredentials").get(0).get("id").asText());
    }

    @Test
    public void hasPasskeyCacheIsInvalidatedByRegistration() throws Exception {
        UUID u = UUID.randomUUID();
        assertFalse(service.hasPasskey(u)); // caches "no"
        register(u, new SoftAuthenticator(), "p");
        assertTrue(service.hasPasskey(u));
    }

    @Test
    public void totalsCountAccountsAndPasskeys() throws Exception {
        int accounts = service.countAccounts();
        int all = service.countAll();
        UUID a = UUID.randomUUID();
        UUID b = UUID.randomUUID();
        register(a, new SoftAuthenticator(), "one");
        register(a, new SoftAuthenticator(), "two");
        register(b, new SoftAuthenticator(), "three");
        assertEquals("two new accounts", accounts + 2, service.countAccounts());
        assertEquals("three new passkeys", all + 3, service.countAll());
        service.removeAll(a);
        assertEquals(accounts + 1, service.countAccounts());
        assertEquals(all + 1, service.countAll());
    }

    @Test
    public void storeBasics() {
        UUID u = UUID.randomUUID();
        StoredCredential c = new StoredCredential(u, "cred-" + u, "key", 0, "x", 1L);
        assertTrue(store.add(c));
        assertFalse("duplicate id", store.add(c));
        assertNotNull(store.findByCredentialId(c.credentialId));
        store.updateSignCount(c.credentialId, 9);
        assertEquals(9, store.findByCredentialId(c.credentialId).signCount);
        assertTrue(store.remove(u, c.credentialId));
        assertNull(store.findByCredentialId(c.credentialId));
    }
}
