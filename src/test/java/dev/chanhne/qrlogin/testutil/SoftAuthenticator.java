package dev.chanhne.qrlogin.testutil;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.upokecenter.cbor.CBORObject;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.UUID;

/** A software passkey: ES256 key, attestation "none". Builds the JSON a browser would send. */
public final class SoftAuthenticator {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();

    public static final int FLAGS_UP_UV_AT = 0x45;
    public static final int FLAGS_UP_UV = 0x05;
    public static final int FLAGS_UP_ONLY = 0x01;
    public static final int FLAGS_UP_AT_NO_UV = 0x41;

    private final KeyPair keyPair;
    public final byte[] credentialId;

    public SoftAuthenticator() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        keyPair = g.generateKeyPair();
        credentialId = new byte[32];
        new SecureRandom().nextBytes(credentialId);
    }

    public static String b64(byte[] b) {
        return B64.encodeToString(b);
    }

    public static byte[] userHandle(UUID u) {
        return ByteBuffer.allocate(16).putLong(u.getMostSignificantBits()).putLong(u.getLeastSignificantBits()).array();
    }

    public static String randomChallenge() {
        return b64(new byte[32]);
    }

    private static byte[] sha(byte[] b) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(b);
    }

    private static byte[] sha(String s) throws Exception {
        return sha(s.getBytes(StandardCharsets.UTF_8));
    }

    private static byte[] cat(byte[]... parts) {
        int n = 0;
        for (byte[] p : parts) {
            n += p.length;
        }
        byte[] out = new byte[n];
        int i = 0;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, out, i, p.length);
            i += p.length;
        }
        return out;
    }

    private static byte[] u32(long v) {
        return ByteBuffer.allocate(4).putInt((int) v).array();
    }

    private static byte[] fixed32(BigInteger v) {
        byte[] r = v.toByteArray();
        byte[] o = new byte[32];
        int n = Math.min(r.length, 32);
        System.arraycopy(r, r.length - n, o, 32 - n, n);
        return o;
    }

    private byte[] cose() {
        ECPublicKey p = (ECPublicKey) keyPair.getPublic();
        CBORObject m = CBORObject.NewMap();
        m.Add(CBORObject.FromObject(1), CBORObject.FromObject(2));
        m.Add(CBORObject.FromObject(3), CBORObject.FromObject(-7));
        m.Add(CBORObject.FromObject(-1), CBORObject.FromObject(1));
        m.Add(CBORObject.FromObject(-2), CBORObject.FromObject(fixed32(p.getW().getAffineX())));
        m.Add(CBORObject.FromObject(-3), CBORObject.FromObject(fixed32(p.getW().getAffineY())));
        return m.EncodeToBytes();
    }

    private static String challengeOf(String optionsJson, String override) throws Exception {
        if (override != null) {
            return override;
        }
        JsonNode pk = MAPPER.readTree(optionsJson).get("publicKey");
        return pk.get("challenge").asText();
    }

    /** The JSON for navigator.credentials.create(). Parameters let tests tamper with one field. */
    public String register(String optionsJson, String origin, String rpId, int flags,
                           String challengeOverride, String fmt) throws Exception {
        String challenge = challengeOf(optionsJson, challengeOverride);
        byte[] authData = cat(sha(rpId), new byte[]{(byte) flags}, u32(0), new byte[16],
                new byte[]{(byte) (credentialId.length >> 8), (byte) credentialId.length}, credentialId, cose());
        CBORObject att = CBORObject.NewMap();
        att.Add(CBORObject.FromObject("fmt"), CBORObject.FromObject(fmt));
        CBORObject stmt = CBORObject.NewMap();
        if (!"none".equals(fmt)) {
            stmt.Add(CBORObject.FromObject("ver"), CBORObject.FromObject("1"));
            stmt.Add(CBORObject.FromObject("response"), CBORObject.FromObject(new byte[]{1, 2, 3}));
        }
        att.Add(CBORObject.FromObject("attStmt"), stmt);
        att.Add(CBORObject.FromObject("authData"), CBORObject.FromObject(authData));
        String clientData = "{\"type\":\"webauthn.create\",\"challenge\":\"" + challenge + "\",\"origin\":\"" + origin
                + "\",\"crossOrigin\":false}";
        return "{\"type\":\"public-key\",\"id\":\"" + b64(credentialId) + "\",\"rawId\":\"" + b64(credentialId)
                + "\",\"response\":{\"attestationObject\":\"" + b64(att.EncodeToBytes()) + "\",\"clientDataJSON\":\""
                + b64(clientData.getBytes(StandardCharsets.UTF_8)) + "\"},\"clientExtensionResults\":{}}";
    }

    public String register(String optionsJson, String origin, String rpId) throws Exception {
        return register(optionsJson, origin, rpId, FLAGS_UP_UV_AT, null, "none");
    }

    /** The JSON for navigator.credentials.get(). */
    public String assertion(String optionsJson, UUID user, String origin, String rpId, int flags, long counter,
                            String challengeOverride, byte[] credentialIdOverride) throws Exception {
        String challenge = challengeOf(optionsJson, challengeOverride);
        byte[] id = credentialIdOverride != null ? credentialIdOverride : credentialId;
        byte[] authData = cat(sha(rpId), new byte[]{(byte) flags}, u32(counter));
        byte[] clientData = ("{\"type\":\"webauthn.get\",\"challenge\":\"" + challenge + "\",\"origin\":\"" + origin
                + "\",\"crossOrigin\":false}").getBytes(StandardCharsets.UTF_8);
        Signature sig = Signature.getInstance("SHA256withECDSA");
        sig.initSign(keyPair.getPrivate());
        sig.update(cat(authData, sha(clientData)));
        return "{\"type\":\"public-key\",\"id\":\"" + b64(id) + "\",\"rawId\":\"" + b64(id)
                + "\",\"response\":{\"authenticatorData\":\"" + b64(authData) + "\",\"clientDataJSON\":\"" + b64(clientData)
                + "\",\"signature\":\"" + b64(sig.sign()) + "\",\"userHandle\":\"" + b64(userHandle(user))
                + "\"},\"clientExtensionResults\":{}}";
    }

    public String assertion(String optionsJson, UUID user, String origin, String rpId, long counter) throws Exception {
        return assertion(optionsJson, user, origin, rpId, FLAGS_UP_UV, counter, null, null);
    }
}
