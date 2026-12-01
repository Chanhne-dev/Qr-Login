package dev.chanhne.qrlogin.web;

import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class DeviceLabelTest {

    private static final String IPHONE_SAFARI = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 "
            + "(KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1";
    private static final String IPHONE_CHROME = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 "
            + "(KHTML, like Gecko) CriOS/122.0.6261.89 Mobile/15E148 Safari/604.1";
    private static final String ANDROID_MODEL = "Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 "
            + "(KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36";
    private static final String ANDROID_REDUCED = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 "
            + "(KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36";
    private static final String ANDROID_SAMSUNG = "Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 "
            + "(KHTML, like Gecko) SamsungBrowser/23.0 Chrome/115.0.0.0 Mobile Safari/537.36";
    private static final String WINDOWS_EDGE = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            + "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0";
    private static final String MAC_SAFARI = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
            + "(KHTML, like Gecko) Version/17.2 Safari/605.1.15";
    private static final String LINUX_FIREFOX = "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0";

    @Test
    public void namesCommonDevices() {
        assertEquals("iPhone (Safari)", DeviceLabel.from(IPHONE_SAFARI));
        assertEquals("iPhone (Chrome)", DeviceLabel.from(IPHONE_CHROME));
        assertEquals("Android Pixel 7 (Chrome)", DeviceLabel.from(ANDROID_MODEL));
        assertEquals("Android (Chrome)", DeviceLabel.from(ANDROID_REDUCED));
        assertEquals("Android SM-S918B (Samsung Internet)", DeviceLabel.from(ANDROID_SAMSUNG));
        assertEquals("Windows (Edge)", DeviceLabel.from(WINDOWS_EDGE));
        assertEquals("Mac (Safari)", DeviceLabel.from(MAC_SAFARI));
        assertEquals("Linux (Firefox)", DeviceLabel.from(LINUX_FIREFOX));
    }

    @Test
    public void missingOrUselessUserAgentGivesAGenericName() {
        assertEquals(DeviceLabel.UNKNOWN, DeviceLabel.from(null));
        assertEquals(DeviceLabel.UNKNOWN, DeviceLabel.from("   "));
        assertEquals(DeviceLabel.UNKNOWN, DeviceLabel.from("curl/8.0"));
    }

    @Test
    public void theResultIsAlwaysSafeToStoreAndPrint() {
        String hostile = "Mozilla/5.0 (Linux; Android 13; \u00a7c&4<script>alert(1)</script>\" OR 1=1;-- " + new String(new char[200]).replace('\0', 'x')
                + ") Chrome/1";
        String label = DeviceLabel.from(hostile);
        assertTrue(label, label.length() <= 64);
        for (char c : new char[]{'\u00a7', '&', '<', '>', '"', ';', '\n'}) {
            assertFalse("label contains " + c + ": " + label, label.indexOf(c) >= 0);
        }
    }
}
