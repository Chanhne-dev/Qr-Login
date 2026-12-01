package dev.chanhne.qrlogin.audit;

import java.util.UUID;

/** Security-relevant events of the passkey flow. */
public interface Audit {

    enum Type { LOGIN_OK, LOGIN_FAILED, REGISTER_OK, REGISTER_FAILED, PASSKEY_REMOVED, SUSPICIOUS }

    void event(Type type, UUID uuid, String playerName, String detail);

    /** Does nothing. */
    Audit NONE = new Audit() {
        @Override
        public void event(Type type, UUID uuid, String playerName, String detail) {
        }
    };
}
