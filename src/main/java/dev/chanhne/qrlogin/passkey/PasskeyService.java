package dev.chanhne.qrlogin.passkey;

import dev.chanhne.qrlogin.audit.Audit;

import com.yubico.webauthn.AssertionRequest;
import com.yubico.webauthn.AssertionResult;
import com.yubico.webauthn.CredentialRepository;
import com.yubico.webauthn.FinishAssertionOptions;
import com.yubico.webauthn.FinishRegistrationOptions;
import com.yubico.webauthn.RegisteredCredential;
import com.yubico.webauthn.RegistrationResult;
import com.yubico.webauthn.RelyingParty;
import com.yubico.webauthn.StartAssertionOptions;
import com.yubico.webauthn.StartRegistrationOptions;
import com.yubico.webauthn.data.AuthenticatorAssertionResponse;
import com.yubico.webauthn.data.AuthenticatorAttestationResponse;
import com.yubico.webauthn.data.AuthenticatorSelectionCriteria;
import com.yubico.webauthn.data.ByteArray;
import com.yubico.webauthn.data.ClientAssertionExtensionOutputs;
import com.yubico.webauthn.data.ClientRegistrationExtensionOutputs;
import com.yubico.webauthn.data.PublicKeyCredential;
import com.yubico.webauthn.data.PublicKeyCredentialCreationOptions;
import com.yubico.webauthn.data.PublicKeyCredentialDescriptor;
import com.yubico.webauthn.data.RelyingPartyIdentity;
import com.yubico.webauthn.data.ResidentKeyRequirement;
import com.yubico.webauthn.data.UserIdentity;
import com.yubico.webauthn.data.UserVerificationRequirement;
import com.yubico.webauthn.data.exception.Base64UrlException;
import com.yubico.webauthn.exception.InvalidSignatureCountException;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * WebAuthn (passkey) ceremonies on top of Yubico's java-webauthn-server.
 * <p>
 * Accounts are identified by UUID (stable even if the player renames).
 * Each challenge object can be finished only once, successfully or not, so a
 * captured response can never be replayed against the same challenge.
 * No Bukkit types here; safe to call from the web threads.
 */
public final class PasskeyService {

    public static final int MAX_CREDENTIALS_PER_ACCOUNT = 5;
    private static final int MAX_CREDENTIAL_ID_LENGTH = 255; // storage column size
    private static final long CEREMONY_TIMEOUT_MS = 120000L;

    /** Pending registration ceremony. Hand {@link #json} to the browser's credentials.create(). */
    public static final class Registration {
        public final String json;
        final UUID uuid;
        final PublicKeyCredentialCreationOptions options;
        final AtomicBoolean used = new AtomicBoolean();

        Registration(UUID uuid, PublicKeyCredentialCreationOptions options) throws IOException {
            this.uuid = uuid;
            this.options = options;
            this.json = options.toCredentialsCreateJson();
        }
    }

    /** Pending login ceremony. Hand {@link #json} to the browser's credentials.get(). */
    public static final class Assertion {
        public final String json;
        final UUID uuid;
        final AssertionRequest request;
        final AtomicBoolean used = new AtomicBoolean();

        Assertion(UUID uuid, AssertionRequest request) throws IOException {
            this.uuid = uuid;
            this.request = request;
            this.json = request.toCredentialsGetJson();
        }
    }

    private static final long HAS_CACHE_MS = 30000L;

    private final CredentialStore store;
    private final RelyingParty relyingParty;
    private final Logger log;
    private final Audit audit;
    /** uuid -> {1 if the account has a passkey else 0, timestamp}. Only used for "should we show a QR". */
    private final Map<UUID, long[]> hasCache = new ConcurrentHashMap<UUID, long[]>();

    /**
     * @param rpId   registrable domain of the login page, e.g. "login.mydomain.com"
     * @param origin exact origin of the login page, e.g. "https://login.mydomain.com"
     */
    public PasskeyService(String rpId, String rpName, String origin, CredentialStore store, Logger log,
                          Audit audit) {
        this.store = store;
        this.log = log;
        this.audit = audit == null ? Audit.NONE : audit;
        this.relyingParty = RelyingParty.builder()
                .identity(RelyingPartyIdentity.builder().id(rpId).name(rpName).build())
                .credentialRepository(new Repository())
                .origins(Collections.singleton(origin))
                .allowUntrustedAttestation(true) // we ask for "none": the key is bound to the account by the login plugin
                .validateSignatureCounter(true)
                .build();
    }

    /** Cached for a few seconds: used to decide whether to show a QR, never to decide whether to log in. */
    public boolean hasPasskey(UUID uuid) {
        long now = System.currentTimeMillis();
        long[] e = hasCache.get(uuid);
        if (e != null && now - e[1] < HAS_CACHE_MS) {
            return e[0] == 1L;
        }
        boolean v = store.hasAny(uuid);
        if (hasCache.size() > 5000) {
            hasCache.clear();
        }
        hasCache.put(uuid, new long[]{v ? 1L : 0L, now});
        return v;
    }

    public int countFor(UUID uuid) {
        return store.findByUuid(uuid).size();
    }

    public int countAccounts() {
        return store.countAccounts();
    }

    public int countAll() {
        return store.countAll();
    }

    public List<StoredCredential> list(UUID uuid) {
        return store.findByUuid(uuid);
    }

    public boolean remove(UUID uuid, String credentialId) {
        boolean removed = store.remove(uuid, credentialId);
        hasCache.remove(uuid);
        return removed;
    }

    public int removeAll(UUID uuid) {
        int n = store.removeAll(uuid);
        hasCache.remove(uuid);
        return n;
    }

    // ------------------------------------------------------------ registration

    public Registration startRegistration(UUID uuid, String playerName) throws PasskeyException {
        if (store.findByUuid(uuid).size() >= MAX_CREDENTIALS_PER_ACCOUNT) {
            throw new PasskeyException(PasskeyException.Reason.LIMIT, "Passkey limit reached (" + MAX_CREDENTIALS_PER_ACCOUNT + ")");
        }
        try {
            PublicKeyCredentialCreationOptions options = relyingParty.startRegistration(
                    StartRegistrationOptions.builder()
                            .user(UserIdentity.builder()
                                    .name(playerName)          // what the phone's passkey prompt shows
                                    .displayName(playerName)
                                    .id(handle(uuid))
                                    .build())
                            .authenticatorSelection(AuthenticatorSelectionCriteria.builder()
                                    .residentKey(ResidentKeyRequirement.DISCOURAGED)
                                    .userVerification(UserVerificationRequirement.REQUIRED)
                                    .build())
                            .timeout(CEREMONY_TIMEOUT_MS)
                            .build());
            // The library finds already-registered passkeys by user name, but we key accounts by UUID
            // and the name is now the player's name, so set the exclude list ourselves.
            options = options.toBuilder().excludeCredentials(excluded(uuid)).build();
            return new Registration(uuid, options);
        } catch (IOException e) {
            throw new PasskeyException(PasskeyException.Reason.OTHER, "Cannot build registration options", e);
        }
    }

    /**
     * Verifies the browser's response and stores the new credential.
     * The caller must have confirmed (again, right now) that the player is logged in.
     */
    public StoredCredential finishRegistration(Registration reg, String responseJson, String label)
            throws PasskeyException {
        if (!reg.used.compareAndSet(false, true)) {
            throw new PasskeyException(PasskeyException.Reason.REJECTED, "Registration challenge already used");
        }
        if (store.findByUuid(reg.uuid).size() >= MAX_CREDENTIALS_PER_ACCOUNT) {
            throw new PasskeyException(PasskeyException.Reason.LIMIT, "Passkey limit reached (" + MAX_CREDENTIALS_PER_ACCOUNT + ")");
        }
        RegistrationResult result;
        try {
            PublicKeyCredential<AuthenticatorAttestationResponse, ClientRegistrationExtensionOutputs> pkc =
                    PublicKeyCredential.parseRegistrationResponseJson(responseJson);
            result = relyingParty.finishRegistration(FinishRegistrationOptions.builder()
                    .request(reg.options)
                    .response(pkc)
                    .build());
        } catch (Exception | LinkageError e) {
            // RegistrationFailedException, IOException, parse errors; LinkageError covers an
            // attestation format whose optional dependency was left out of the jar (e.g. SafetyNet)
            throw new PasskeyException(PasskeyException.Reason.REJECTED, "Registration rejected: " + e.getMessage(), e);
        }

        String credentialId = result.getKeyId().getId().getBase64Url();
        if (credentialId.length() > MAX_CREDENTIAL_ID_LENGTH) {
            throw new PasskeyException(PasskeyException.Reason.REJECTED, "Credential id too long");
        }
        String safeLabel = label == null ? "" : label.trim();
        if (safeLabel.length() > 64) {
            safeLabel = safeLabel.substring(0, 64);
        }
        StoredCredential credential = new StoredCredential(reg.uuid, credentialId,
                result.getPublicKeyCose().getBase64Url(), result.getSignatureCount(),
                safeLabel, System.currentTimeMillis());
        if (!store.add(credential)) {
            throw new PasskeyException(PasskeyException.Reason.DUPLICATE, "This passkey is already registered");
        }
        hasCache.remove(reg.uuid);
        return credential;
    }

    // ------------------------------------------------------------------- login

    /** @throws PasskeyException if the account has no passkey */
    public Assertion startAssertion(UUID uuid) throws PasskeyException {
        if (!store.hasAny(uuid)) {
            throw new PasskeyException(PasskeyException.Reason.NO_PASSKEY, "No passkey registered for this account");
        }
        try {
            AssertionRequest request = relyingParty.startAssertion(StartAssertionOptions.builder()
                    .username(uuid.toString())
                    .userVerification(UserVerificationRequirement.REQUIRED)
                    .timeout(CEREMONY_TIMEOUT_MS)
                    .build());
            return new Assertion(uuid, request);
        } catch (IOException e) {
            throw new PasskeyException(PasskeyException.Reason.OTHER, "Cannot build assertion options", e);
        }
    }

    /**
     * @return true only when the response is a valid signature, from a credential registered
     *         to exactly this account, with user verification and a sane signature counter.
     *         Any failure returns false; a challenge object accepts one attempt only.
     */
    public boolean finishAssertion(Assertion assertion, String responseJson) {
        if (!assertion.used.compareAndSet(false, true)) {
            return false;
        }
        try {
            PublicKeyCredential<AuthenticatorAssertionResponse, ClientAssertionExtensionOutputs> pkc =
                    PublicKeyCredential.parseAssertionResponseJson(responseJson);
            AssertionResult result = relyingParty.finishAssertion(FinishAssertionOptions.builder()
                    .request(assertion.request)
                    .response(pkc)
                    .build());

            if (!result.isSuccess()) {
                return false;
            }
            if (!result.isSignatureCounterValid()) {
                warn("Signature counter regression: possible cloned passkey for " + assertion.uuid);
                audit.event(Audit.Type.SUSPICIOUS, assertion.uuid, null,
                        "signature counter regression (possible cloned passkey)");
                return false;
            }
            if (!assertion.uuid.toString().equals(result.getUsername())) {
                return false;
            }
            store.updateSignCount(result.getCredential().getCredentialId().getBase64Url(),
                    result.getSignatureCount());
            return true;
        } catch (InvalidSignatureCountException e) {
            // the library refuses a counter that did not increase: a copy of the key is in use somewhere
            warn("Signature counter regression: possible cloned passkey for " + assertion.uuid);
            audit.event(Audit.Type.SUSPICIOUS, assertion.uuid, null,
                    "signature counter regression (possible cloned passkey)");
            return false;
        } catch (Exception | LinkageError e) { // AssertionFailedException, IOException, parse errors
            if (log != null) {
                log.log(Level.FINE, "Passkey assertion rejected: " + e.getMessage());
            }
            return false;
        }
    }

    // ------------------------------------------------------------------ helpers

    private void warn(String message) {
        if (log != null) {
            log.warning(message);
        }
    }

    private Set<PublicKeyCredentialDescriptor> excluded(UUID uuid) {
        Set<PublicKeyCredentialDescriptor> out = new HashSet<PublicKeyCredentialDescriptor>();
        for (StoredCredential c : store.findByUuid(uuid)) {
            out.add(PublicKeyCredentialDescriptor.builder().id(b64(c.credentialId)).build());
        }
        return out;
    }

    static ByteArray handle(UUID uuid) {
        ByteBuffer b = ByteBuffer.allocate(16);
        b.putLong(uuid.getMostSignificantBits());
        b.putLong(uuid.getLeastSignificantBits());
        return new ByteArray(b.array());
    }

    private static UUID uuidOf(ByteArray handle) {
        byte[] raw = handle.getBytes();
        if (raw.length != 16) {
            return null;
        }
        ByteBuffer b = ByteBuffer.wrap(raw);
        return new UUID(b.getLong(), b.getLong());
    }

    private static UUID parseUuid(String s) {
        try {
            return UUID.fromString(s);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static ByteArray b64(String value) {
        try {
            return ByteArray.fromBase64Url(value);
        } catch (Base64UrlException e) {
            throw new IllegalStateException("Corrupt base64url value in store", e);
        }
    }

    /** Lets the library read credentials from our store. The "username" is the account UUID. */
    private final class Repository implements CredentialRepository {

        @Override
        public Set<PublicKeyCredentialDescriptor> getCredentialIdsForUsername(String username) {
            UUID uuid = parseUuid(username);
            return uuid == null ? new HashSet<PublicKeyCredentialDescriptor>() : excluded(uuid);
        }

        @Override
        public Optional<ByteArray> getUserHandleForUsername(String username) {
            UUID uuid = parseUuid(username);
            return uuid != null && store.hasAny(uuid) ? Optional.of(handle(uuid)) : Optional.<ByteArray>empty();
        }

        @Override
        public Optional<String> getUsernameForUserHandle(ByteArray userHandle) {
            UUID uuid = uuidOf(userHandle);
            return uuid != null && store.hasAny(uuid) ? Optional.of(uuid.toString()) : Optional.<String>empty();
        }

        @Override
        public Optional<RegisteredCredential> lookup(ByteArray credentialId, ByteArray userHandle) {
            StoredCredential c = store.findByCredentialId(credentialId.getBase64Url());
            if (c == null || !handle(c.uuid).equals(userHandle)) {
                return Optional.<RegisteredCredential>empty();
            }
            return Optional.of(toRegistered(c));
        }

        @Override
        public Set<RegisteredCredential> lookupAll(ByteArray credentialId) {
            StoredCredential c = store.findByCredentialId(credentialId.getBase64Url());
            return c == null ? Collections.<RegisteredCredential>emptySet()
                    : Collections.singleton(toRegistered(c));
        }

        private RegisteredCredential toRegistered(StoredCredential c) {
            return RegisteredCredential.builder()
                    .credentialId(b64(c.credentialId))
                    .userHandle(handle(c.uuid))
                    .publicKeyCose(b64(c.publicKeyCose))
                    .signatureCount(c.signCount)
                    .build();
        }
    }
}
