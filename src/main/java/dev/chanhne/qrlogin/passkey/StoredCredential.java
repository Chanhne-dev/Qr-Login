package dev.chanhne.qrlogin.passkey;

import java.util.UUID;

/** One registered passkey. Binary values are kept as unpadded base64url strings. */
public final class StoredCredential {

    public final UUID uuid;
    public final String credentialId;
    public final String publicKeyCose;
    public final long signCount;
    public final String label;
    public final long createdAt;

    public StoredCredential(UUID uuid, String credentialId, String publicKeyCose,
                            long signCount, String label, long createdAt) {
        this.uuid = uuid;
        this.credentialId = credentialId;
        this.publicKeyCose = publicKeyCose;
        this.signCount = signCount;
        this.label = label;
        this.createdAt = createdAt;
    }
}
