package dev.chanhne.qrlogin.passkey;

import java.util.List;
import java.util.UUID;

/** Persistence for passkeys. Blocking: never call from the main / region thread on a slow database. */
public interface CredentialStore {

    List<StoredCredential> findByUuid(UUID uuid);

    /** Credential with this id, or null. Credential ids are globally unique. */
    StoredCredential findByCredentialId(String credentialId);

    /** @return false if a credential with the same id already exists */
    boolean add(StoredCredential credential);

    void updateSignCount(String credentialId, long signCount);

    /** Removes one credential, only if it belongs to {@code uuid}. */
    boolean remove(UUID uuid, String credentialId);

    int removeAll(UUID uuid);

    boolean hasAny(UUID uuid);

    /** Number of accounts that have at least one passkey. */
    int countAccounts();

    /** Number of passkeys in total. */
    int countAll();
}
