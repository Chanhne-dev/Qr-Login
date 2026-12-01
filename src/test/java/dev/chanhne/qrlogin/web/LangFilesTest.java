package dev.chanhne.qrlogin.web;

import dev.chanhne.qrlogin.session.AuthSession;

import org.junit.Assume;
import org.junit.Test;
import org.yaml.snakeyaml.Yaml;
import java.io.File;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

/** The bundled language files must stay complete and consistent with each other and with the code. */
public class LangFilesTest {

    private static final String[] STEP_KEYS = {"expired", "code-first", "too-many-attempts", "not-logged-in", "no-passkey",
            "rejected", "limit", "duplicate", "no-pending", "not-accepted", "too-many-failed", "signed-in", "registered", "too-large"};
    private static final String[] ERROR_KEYS = {"err-expired", "err-invalid", "err-many-requests", "err-too-many-codes",
            "err-method", "err-refused", "err-server"};
    private static final Pattern PLACEHOLDER = Pattern.compile("\\{[a-z]+\\}");

    @SuppressWarnings("unchecked")
    private static Map<String, String> load(String code) throws Exception {
        try (InputStream in = LangFilesTest.class.getResourceAsStream("/lang/" + code + ".yml")) {
            Object root = new Yaml().load(new InputStreamReader(in, StandardCharsets.UTF_8));
            Map<String, String> flat = new TreeMap<String, String>();
            flatten("", (Map<String, Object>) root, flat);
            return flat;
        }
    }

    @SuppressWarnings("unchecked")
    private static void flatten(String prefix, Map<String, Object> map, Map<String, String> out) {
        for (Map.Entry<String, Object> e : map.entrySet()) {
            String key = prefix + e.getKey();
            if (e.getValue() instanceof Map) {
                flatten(key + ".", (Map<String, Object>) e.getValue(), out);
            } else {
                out.put(key, String.valueOf(e.getValue()));
            }
        }
    }

    private static Set<String> placeholders(String text) {
        Set<String> out = new TreeSet<String>();
        Matcher m = PLACEHOLDER.matcher(text);
        while (m.find()) {
            out.add(m.group());
        }
        return out;
    }

    @Test
    public void everyLanguageHasTheSameKeysAndPlaceholdersAsEnglish() throws Exception {
        Map<String, String> en = load("en");
        Map<String, String> vi = load("vi");
        assertEquals("keys of vi.yml differ from en.yml", en.keySet(), vi.keySet());
        for (String key : en.keySet()) {
            assertFalse("empty text in en: " + key, en.get(key).trim().isEmpty());
            assertFalse("empty text in vi: " + key, vi.get(key).trim().isEmpty());
            assertEquals("placeholders differ for " + key, placeholders(en.get(key)), placeholders(vi.get(key)));
        }
    }

    private static final class Recording implements WebText {
        final Map<String, String> texts;
        final Set<String> missing = new TreeSet<String>();

        Recording(Map<String, String> texts) {
            this.texts = texts;
        }

        public String t(String key) {
            String v = texts.get(key);
            if (v == null) {
                missing.add(key);
                return key;
            }
            return v;
        }
    }

    @Test
    public void everyTextTheCodeAsksForExists() throws Exception {
        for (String lang : new String[]{"en", "vi"}) {
            Recording text = new Recording(load(lang));
            WebPages pages = new WebPages(text);
            for (AuthSession.Type type : AuthSession.Type.values()) {
                pages.confirm("Srv", "Steve", type, "web.wrong-code");
                pages.ceremony("Srv", "Steve", type, "nonce");
            }
            for (String key : ERROR_KEYS) {
                pages.result(false, "web." + key);
            }
            pages.result(true, "web.step.signed-in");
            for (String key : STEP_KEYS) {
                text.t("web.step." + key);
            }
            assertTrue(lang + " is missing texts: " + text.missing, text.missing.isEmpty());
        }
    }

    @Test
    public void theInlineScriptStaysValidWithEveryLanguage() throws Exception {
        Assume.assumeTrue("node is not installed", nodeAvailable());
        for (String lang : new String[]{"en", "vi"}) {
            WebPages pages = new WebPages(new Recording(load(lang)));
            for (AuthSession.Type type : AuthSession.Type.values()) {
                String html = pages.ceremony("S\"rv", "Steve", type, "nonce");
                Matcher m = Pattern.compile("<script nonce=\"nonce\">([\\s\\S]*?)</script>").matcher(html);
                assertTrue(m.find());
                File js = File.createTempFile("page", ".js");
                Files.write(js.toPath(), m.group(1).getBytes(StandardCharsets.UTF_8));
                Process p = new ProcessBuilder("node", "--check", js.getPath()).redirectErrorStream(true).start();
                String out = new String(readAll(p.getInputStream()), StandardCharsets.UTF_8);
                assertEquals(lang + "/" + type + " script is not valid JavaScript: " + out, 0, p.waitFor());
                js.delete();
            }
        }
    }

    private static boolean nodeAvailable() {
        try {
            return new ProcessBuilder("node", "--version").start().waitFor() == 0;
        } catch (Exception e) {
            return false;
        }
    }

    private static byte[] readAll(InputStream in) throws Exception {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        byte[] b = new byte[2048];
        int n;
        while ((n = in.read(b)) > 0) {
            out.write(b, 0, n);
        }
        return out.toByteArray();
    }

    @Test
    public void vietnameseTextsAreRealUnicode() throws Exception {
        String text = load("vi").get("web.h-error");
        assertTrue(text, text.contains("\u00f4") || text.contains("\u1ec3") || text.contains("\u1ee5"));
        assertEquals(Arrays.asList("vi"), Arrays.asList(load("vi").get("web.html-lang")));
    }
}
