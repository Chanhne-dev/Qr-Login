package dev.chanhne.qrlogin.web;

import dev.chanhne.qrlogin.session.ApproveResult;
import dev.chanhne.qrlogin.session.AuthSession;
import dev.chanhne.qrlogin.session.StepResult;
import dev.chanhne.qrlogin.session.WebHandler;
import dev.chanhne.qrlogin.testutil.TestTexts;
import org.junit.Test;

import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.ServerSocket;
import java.net.URL;
import java.util.concurrent.atomic.AtomicReference;
import java.util.logging.Logger;

import static org.junit.Assert.assertEquals;

/** The device name of a new passkey comes from the request's User-Agent, never from the client's own label. */
public class AuthWebServerLabelTest {

    private static final String TOKEN = "aaaaaaaaaaaaaaaaaaaaaa";

    private static String post(int port, String query, String userAgent) throws Exception {
        HttpURLConnection c = (HttpURLConnection) new URL("http://127.0.0.1:" + port + "/s/" + TOKEN + "/finish" + query).openConnection();
        c.setRequestMethod("POST");
        c.setDoOutput(true);
        if (userAgent != null) {
            c.setRequestProperty("User-Agent", userAgent);
        }
        OutputStream os = c.getOutputStream();
        os.write("{}".getBytes("UTF-8"));
        os.close();
        c.getResponseCode();
        return null;
    }

    @Test
    public void clientSuppliedLabelIsIgnored() throws Exception {
        int port;
        try (ServerSocket s = new ServerSocket(0)) {
            port = s.getLocalPort();
        }
        final AtomicReference<String> seen = new AtomicReference<String>();
        WebHandler handler = new WebHandler() {
            public AuthSession find(String token) {
                return null;
            }

            public ApproveResult verifyCode(String token, String code) {
                return null;
            }

            public StepResult begin(String token) {
                return null;
            }

            public StepResult finish(String token, String json, String label) {
                seen.set(label);
                return StepResult.done("registered");
            }
        };
        AuthWebServer.Options o = new AuthWebServer.Options();
        o.port = port;
        o.allowedOrigin = "http://localhost:" + port;
        AuthWebServer web = new AuthWebServer(o, handler, new TestTexts(), Logger.getLogger("label-test"));
        web.start();
        try {
            String iphone = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 "
                    + "(KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1";
            post(port, "?label=Hacker%20Phone", iphone);
            assertEquals("iPhone (Safari)", seen.get());

            post(port, "", null);
            assertEquals(DeviceLabel.UNKNOWN, seen.get());
        } finally {
            web.stop();
        }
    }
}
