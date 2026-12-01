package dev.chanhne.qrlogin.web;

import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.X509ExtendedKeyManager;
import javax.net.ssl.X509KeyManager;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;
import java.util.Collection;

/**
 * TLS from PEM files (certificate chain + unencrypted PKCS#8 private key), JDK only.
 * The SSLContext is created once; {@link #reload()} swaps the key material underneath it, so a
 * renewed certificate applies to new connections without restarting the server.
 */
public final class TlsContext {

    private final File certFile;
    private final File keyFile;
    private final SwappableKeyManager keys;
    private final SSLContext context;

    public TlsContext(File certFile, File keyFile) throws Exception {
        this.certFile = certFile;
        this.keyFile = keyFile;
        this.keys = new SwappableKeyManager(loadKeyManager(certFile, keyFile));
        this.context = SSLContext.getInstance("TLS");
        this.context.init(new KeyManager[]{keys}, null, null);
    }

    public SSLContext sslContext() {
        return context;
    }

    /** Re-reads the files. On any error the previous certificate stays in use and the exception is thrown. */
    public void reload() throws Exception {
        keys.delegate = loadKeyManager(certFile, keyFile);
    }

    private static X509KeyManager loadKeyManager(File certFile, File keyFile) throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        Collection<? extends Certificate> certs;
        try (InputStream in = new FileInputStream(certFile)) {
            certs = cf.generateCertificates(in);
        }
        if (certs.isEmpty()) {
            throw new IllegalArgumentException("No certificate found in " + certFile.getName());
        }

        String pem = new String(Files.readAllBytes(keyFile.toPath()), StandardCharsets.UTF_8);
        if (pem.contains("BEGIN RSA PRIVATE KEY") || pem.contains("BEGIN EC PRIVATE KEY") || pem.contains("ENCRYPTED")) {
            throw new IllegalArgumentException("The key must be an unencrypted PKCS#8 PEM (BEGIN PRIVATE KEY). "
                    + "Convert it with: openssl pkcs8 -topk8 -nocrypt -in key.pem -out key-pkcs8.pem");
        }
        byte[] der = Base64.getMimeDecoder().decode(pem.replaceAll("-----[A-Z ]+-----", "").trim());
        PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(der);
        PrivateKey key = null;
        for (String algorithm : new String[]{"RSA", "EC"}) {
            try {
                key = KeyFactory.getInstance(algorithm).generatePrivate(spec);
                break;
            } catch (GeneralSecurityException ignored) {
                // try the next key type
            }
        }
        if (key == null) {
            throw new IllegalArgumentException("Unsupported private key type in " + keyFile.getName() + " (RSA or EC expected)");
        }

        char[] password = "qrlogin".toCharArray();
        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, null);
        ks.setKeyEntry("qrlogin", key, password, certs.toArray(new Certificate[0]));
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, password);
        for (KeyManager km : kmf.getKeyManagers()) {
            if (km instanceof X509KeyManager) {
                return (X509KeyManager) km;
            }
        }
        throw new IllegalStateException("No X509 key manager available");
    }

    /** Forwards every call to the current delegate. */
    private static final class SwappableKeyManager extends X509ExtendedKeyManager {

        volatile X509KeyManager delegate;

        SwappableKeyManager(X509KeyManager delegate) {
            this.delegate = delegate;
        }

        @Override
        public String[] getClientAliases(String keyType, Principal[] issuers) {
            return delegate.getClientAliases(keyType, issuers);
        }

        @Override
        public String chooseClientAlias(String[] keyType, Principal[] issuers, Socket socket) {
            return delegate.chooseClientAlias(keyType, issuers, socket);
        }

        @Override
        public String[] getServerAliases(String keyType, Principal[] issuers) {
            return delegate.getServerAliases(keyType, issuers);
        }

        @Override
        public String chooseServerAlias(String keyType, Principal[] issuers, Socket socket) {
            return delegate.chooseServerAlias(keyType, issuers, socket);
        }

        @Override
        public String chooseEngineServerAlias(String keyType, Principal[] issuers, SSLEngine engine) {
            X509KeyManager d = delegate;
            if (d instanceof X509ExtendedKeyManager) {
                return ((X509ExtendedKeyManager) d).chooseEngineServerAlias(keyType, issuers, engine);
            }
            return d.chooseServerAlias(keyType, issuers, null);
        }

        @Override
        public X509Certificate[] getCertificateChain(String alias) {
            return delegate.getCertificateChain(alias);
        }

        @Override
        public PrivateKey getPrivateKey(String alias) {
            return delegate.getPrivateKey(alias);
        }
    }
}
