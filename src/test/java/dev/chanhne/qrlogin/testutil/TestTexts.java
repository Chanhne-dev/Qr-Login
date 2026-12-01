package dev.chanhne.qrlogin.testutil;

import dev.chanhne.qrlogin.web.WebText;

import java.util.HashMap;
import java.util.Map;

/** English texts for the few strings tests look for; every other key answers itself. */
public final class TestTexts implements WebText {

    private static final Map<String, String> TEXTS = new HashMap<String, String>();

    static {
        TEXTS.put("web.wrong-code", "Wrong code, try again.");
        TEXTS.put("web.html-lang", "en");
        TEXTS.put("web.step.expired", "This link has expired.");
        TEXTS.put("web.step.signed-in", "Signed in.");
    }

    @Override
    public String t(String key) {
        String v = TEXTS.get(key);
        return v == null ? key : v;
    }
}
