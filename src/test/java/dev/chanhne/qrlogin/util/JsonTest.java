package dev.chanhne.qrlogin.util;

import org.junit.Test;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;

public class JsonTest {

    @Test
    public void quotesAndEscapesWhatBreaksJsonAndInlineScripts() {
        assertEquals("\"a\\\"b\\\\c\\n\"", Json.quote("a\"b\\c\n"));
        String s = Json.quote("</script><!--&");
        assertFalse(s.contains("<"));
        assertFalse(s.contains(">"));
        assertFalse(s.contains("&"));
        assertEquals("\"\\u2028\"", Json.quote("\u2028"));
        assertEquals("\"\"", Json.quote(null));
        assertEquals("\"Xin ch\u00e0o\"", Json.quote("Xin ch\u00e0o"));
    }
}
