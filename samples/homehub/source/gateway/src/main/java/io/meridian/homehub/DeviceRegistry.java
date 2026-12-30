package io.meridian.homehub;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.HexFormat;

/** Stores paired devices in SQLite. */
final class DeviceRegistry {
    private final Connection db;

    DeviceRegistry(String path) throws SQLException {
        db = DriverManager.getConnection("jdbc:sqlite:" + path);
        try (var st = db.createStatement()) {
            st.execute("CREATE TABLE IF NOT EXISTS devices(serial TEXT PRIMARY KEY, code TEXT NOT NULL, token TEXT)");
        }
    }

    boolean codeMatches(String serial, String code) {
        return same(lookup("SELECT code FROM devices WHERE serial=?", serial), code);
    }

    boolean tokenMatches(String serial, String token) {
        return same(lookup("SELECT token FROM devices WHERE serial=?", serial), token);
    }

    synchronized String issueToken(String serial) {
        byte[] raw = new byte[32];
        new SecureRandom().nextBytes(raw);
        String token = HexFormat.of().formatHex(raw);
        try (PreparedStatement st = db.prepareStatement("UPDATE devices SET token=? WHERE serial=?")) {
            st.setString(1, token);
            st.setString(2, serial);
            st.executeUpdate();
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
        return token;
    }

    private synchronized String lookup(String sql, String serial) {
        try (PreparedStatement st = db.prepareStatement(sql)) {
            st.setString(1, serial);
            ResultSet rs = st.executeQuery();
            return rs.next() ? rs.getString(1) : null;
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
    }

    private static boolean same(String a, String b) {
        return a != null && b != null && MessageDigest.isEqual(a.getBytes(), b.getBytes());
    }
}
