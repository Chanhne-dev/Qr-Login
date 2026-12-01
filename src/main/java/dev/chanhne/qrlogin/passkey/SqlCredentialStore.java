package dev.chanhne.qrlogin.passkey;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/**
 * Plain JDBC store that sticks to SQL understood by SQLite, MySQL/MariaDB and H2.
 * One short-lived connection per call (the volume is a few queries per login).
 * Every operation is serialised: SQLite allows a single writer and reports
 * "database is locked" when several threads write at once.
 */
public final class SqlCredentialStore implements CredentialStore {

    private static final String TABLE = "qrlogin_passkeys";

    private final String url;
    private final String user;
    private final String password;

    /** Store in a SQLite file (the driver is bundled with Spigot/Paper). */
    public static SqlCredentialStore sqlite(java.io.File file) {
        return new SqlCredentialStore("jdbc:sqlite:" + file.getAbsolutePath(), null, null);
    }

    public SqlCredentialStore(String jdbcUrl, String user, String password) {
        if (jdbcUrl.startsWith("jdbc:mysql:")) {
            // newer connectors register themselves; load explicitly for old server builds
            for (String driver : new String[]{"com.mysql.cj.jdbc.Driver", "com.mysql.jdbc.Driver"}) {
                try {
                    Class.forName(driver);
                    break;
                } catch (ClassNotFoundException ignored) {
                    // try the next one
                }
            }
        }
        if (jdbcUrl.startsWith("jdbc:sqlite:")) {
            try {
                Class.forName("org.sqlite.JDBC"); // make sure the driver is registered
            } catch (ClassNotFoundException e) {
                throw new StoreException("SQLite driver (org.sqlite.JDBC) not found on this server", e);
            }
        }
        this.url = jdbcUrl;
        this.user = user;
        this.password = password;
        try (Connection c = open(); Statement st = c.createStatement()) {
            st.executeUpdate("CREATE TABLE IF NOT EXISTS " + TABLE + " ("
                    + "credential_id VARCHAR(255) NOT NULL PRIMARY KEY, "
                    + "uuid VARCHAR(36) NOT NULL, "
                    + "public_key TEXT NOT NULL, "
                    + "sign_count BIGINT NOT NULL, "
                    + "label VARCHAR(64), "
                    + "created_at BIGINT NOT NULL)");
        } catch (SQLException e) {
            throw new StoreException("Cannot initialise passkey table", e);
        }
    }

    private Connection open() throws SQLException {
        Connection c = user == null || user.isEmpty()
                ? DriverManager.getConnection(url)
                : DriverManager.getConnection(url, user, password);
        if (url.startsWith("jdbc:sqlite:")) {
            try (Statement st = c.createStatement()) {
                st.execute("PRAGMA busy_timeout=5000");
                st.execute("PRAGMA journal_mode=WAL");
            } catch (SQLException ignored) {
                // an old bundled driver without these pragmas still works
            }
        }
        return c;
    }

    @Override
    public synchronized List<StoredCredential> findByUuid(UUID uuid) {
        String sql = "SELECT credential_id, uuid, public_key, sign_count, label, created_at FROM " + TABLE
                + " WHERE uuid = ? ORDER BY created_at, credential_id";
        try (Connection c = open(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, uuid.toString());
            try (ResultSet rs = ps.executeQuery()) {
                List<StoredCredential> out = new ArrayList<StoredCredential>();
                while (rs.next()) {
                    out.add(read(rs));
                }
                return out;
            }
        } catch (SQLException e) {
            throw new StoreException("findByUuid failed", e);
        }
    }

    @Override
    public synchronized StoredCredential findByCredentialId(String credentialId) {
        String sql = "SELECT credential_id, uuid, public_key, sign_count, label, created_at FROM " + TABLE
                + " WHERE credential_id = ?";
        try (Connection c = open(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, credentialId);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? read(rs) : null;
            }
        } catch (SQLException e) {
            throw new StoreException("findByCredentialId failed", e);
        }
    }

    @Override
    public synchronized boolean add(StoredCredential cr) {
        if (findByCredentialId(cr.credentialId) != null) {
            return false;
        }
        String sql = "INSERT INTO " + TABLE
                + " (credential_id, uuid, public_key, sign_count, label, created_at) VALUES (?, ?, ?, ?, ?, ?)";
        try (Connection c = open(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, cr.credentialId);
            ps.setString(2, cr.uuid.toString());
            ps.setString(3, cr.publicKeyCose);
            ps.setLong(4, cr.signCount);
            ps.setString(5, cr.label);
            ps.setLong(6, cr.createdAt);
            ps.executeUpdate();
            return true;
        } catch (SQLException e) {
            // a concurrent insert of the same id hits the primary key
            if (findByCredentialId(cr.credentialId) != null) {
                return false;
            }
            throw new StoreException("add failed", e);
        }
    }

    @Override
    public synchronized void updateSignCount(String credentialId, long signCount) {
        String sql = "UPDATE " + TABLE + " SET sign_count = ? WHERE credential_id = ?";
        try (Connection c = open(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setLong(1, signCount);
            ps.setString(2, credentialId);
            ps.executeUpdate();
        } catch (SQLException e) {
            throw new StoreException("updateSignCount failed", e);
        }
    }

    @Override
    public synchronized boolean remove(UUID uuid, String credentialId) {
        String sql = "DELETE FROM " + TABLE + " WHERE uuid = ? AND credential_id = ?";
        try (Connection c = open(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, uuid.toString());
            ps.setString(2, credentialId);
            return ps.executeUpdate() > 0;
        } catch (SQLException e) {
            throw new StoreException("remove failed", e);
        }
    }

    @Override
    public synchronized int removeAll(UUID uuid) {
        String sql = "DELETE FROM " + TABLE + " WHERE uuid = ?";
        try (Connection c = open(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, uuid.toString());
            return ps.executeUpdate();
        } catch (SQLException e) {
            throw new StoreException("removeAll failed", e);
        }
    }

    @Override
    public synchronized boolean hasAny(UUID uuid) {
        String sql = "SELECT 1 FROM " + TABLE + " WHERE uuid = ?";
        try (Connection c = open(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, uuid.toString());
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        } catch (SQLException e) {
            throw new StoreException("hasAny failed", e);
        }
    }

    @Override
    public synchronized int countAccounts() {
        return queryInt("SELECT COUNT(DISTINCT uuid) FROM " + TABLE);
    }

    @Override
    public synchronized int countAll() {
        return queryInt("SELECT COUNT(*) FROM " + TABLE);
    }

    private int queryInt(String sql) {
        try (Connection c = open(); Statement st = c.createStatement(); ResultSet rs = st.executeQuery(sql)) {
            return rs.next() ? rs.getInt(1) : 0;
        } catch (SQLException e) {
            throw new StoreException("count failed", e);
        }
    }

    private static StoredCredential read(ResultSet rs) throws SQLException {
        return new StoredCredential(
                UUID.fromString(rs.getString("uuid")),
                rs.getString("credential_id"),
                rs.getString("public_key"),
                rs.getLong("sign_count"),
                rs.getString("label"),
                rs.getLong("created_at"));
    }
}
