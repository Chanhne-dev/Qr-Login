package dev.chanhne.qrlogin.session;

/** What the web layer needs from the login logic (keeps the web server free of Bukkit types). */
public interface WebHandler {

    /** Live session for the confirm page, or null if unknown / expired / used. */
    AuthSession find(String token);

    /** Step 1: the code typed on the phone. OK unlocks step 2 but logs nobody in. */
    ApproveResult verifyCode(String token, String code);

    /** Step 2: WebAuthn options for the browser (credentials.create / credentials.get). */
    StepResult begin(String token);

    /** Step 3: the browser's signed response. {@code label} is the device name taken from the request (registration only). */
    StepResult finish(String token, String credentialJson, String label);
}
