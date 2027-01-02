package com.cybershield.repository;

import com.cybershield.exceptions.DatabaseAccessException;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;

public class DatabaseManager {

    private static final String SQLITE_DRIVER_CLASS = "org.sqlite.JDBC";
    private static final String PRAGMA_WAL = "PRAGMA journal_mode=WAL;";
    private static final String PRAGMA_SYNC = "PRAGMA synchronous=NORMAL;";
    private static final String PRAGMA_TIMEOUT = "PRAGMA busy_timeout=3000;";

    static {
        try {
            Class.forName(SQLITE_DRIVER_CLASS);
        } catch (ClassNotFoundException ignored) {
            // JDBC 4.0+ auto-discovers driver on the classpath
        }
    }

    private final String dbFilePath;
    private final String jdbcUrl;

    public DatabaseManager() {
        this("cybershield.db");
    }

    public DatabaseManager(String dbFilePath) {
        this.dbFilePath = dbFilePath;
        this.jdbcUrl = "jdbc:sqlite:" + dbFilePath;
        initializeSchema();
    }

    public Connection getConnection() throws SQLException {
        Connection conn = DriverManager.getConnection(jdbcUrl);
        try (Statement stmt = conn.createStatement()) {
            stmt.execute(PRAGMA_WAL);
            stmt.execute(PRAGMA_SYNC);
            stmt.execute(PRAGMA_TIMEOUT);
        }
        return conn;
    }

    /**
     * Opens a JDBC connection wrapping SQLException into a checked domain exception
     * (course: Exception.pdf — custom extends Exception with try/catch/throw).
     */
    public Connection openCheckedConnection() throws DatabaseAccessException {
        try {
            return getConnection();
        } catch (SQLException e) {
            throw new DatabaseAccessException("Failed to open SQLite connection: " + jdbcUrl, e);
        }
    }

    public final synchronized void initializeSchema() {
        String createEvents = """
                CREATE TABLE IF NOT EXISTS network_events (
                    id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    destination_ip TEXT NOT NULL,
                    source_host TEXT NOT NULL,
                    port INTEGER NOT NULL,
                    event_type TEXT NOT NULL,
                    bytes_transferred INTEGER NOT NULL,
                    risk_score INTEGER NOT NULL,
                    suspicious INTEGER NOT NULL,
                    tags TEXT,
                    details TEXT
                );
                """;

        String createAlerts = """
                CREATE TABLE IF NOT EXISTS security_alerts (
                    id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    threat_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    description TEXT,
                    related_event_count INTEGER NOT NULL,
                    acknowledged INTEGER NOT NULL,
                    blocked INTEGER NOT NULL
                );
                """;

        String createBlocked = """
                CREATE TABLE IF NOT EXISTS blocked_ips (
                    ip_address TEXT PRIMARY KEY,
                    reason TEXT NOT NULL,
                    blocked_at TEXT NOT NULL,
                    expires_at TEXT,
                    risk_score INTEGER NOT NULL,
                    auto_blocked INTEGER NOT NULL
                );
                """;

        try (Connection conn = getConnection(); Statement stmt = conn.createStatement()) {
            stmt.execute(createEvents);
            stmt.execute(createAlerts);
            stmt.execute(createBlocked);
            stmt.execute("CREATE INDEX IF NOT EXISTS idx_events_ts ON network_events(timestamp);");
            stmt.execute("CREATE INDEX IF NOT EXISTS idx_events_ip ON network_events(source_ip);");
            stmt.execute("CREATE INDEX IF NOT EXISTS idx_alerts_ts ON security_alerts(timestamp);");
            stmt.execute("CREATE INDEX IF NOT EXISTS idx_alerts_ip ON security_alerts(source_ip);");
            
            try {
                stmt.execute("ALTER TABLE blocked_ips ADD COLUMN expires_at TEXT;");
            } catch (SQLException ignored) {
                
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to initialize SQLite schema", e);
        }
    }

    public synchronized void clearAllData() {
        try (Connection conn = getConnection(); Statement stmt = conn.createStatement()) {
            stmt.execute("DELETE FROM network_events;");
            stmt.execute("DELETE FROM security_alerts;");
            stmt.execute("DELETE FROM blocked_ips;");
        } catch (SQLException e) {
            throw new IllegalStateException("Failed to clear database", e);
        }
    }

    public synchronized boolean isHealthy() {
        try (Connection conn = getConnection();
             Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery("SELECT 1;")) {
            return rs.next();
        } catch (SQLException e) {
            return false;
        }
    }

    public long getDatabaseSizeKb() {
        try {
            Path p = Path.of(dbFilePath);
            return Files.exists(p) ? Files.size(p) / 1024L : 0L;
        } catch (IOException e) {
            return 0L;
        }
    }

    public synchronized void backupDatabase(Path backupTarget) throws IOException {
        Path source = Path.of(dbFilePath);
        if (Files.exists(source)) {
            Files.copy(source, backupTarget, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    public synchronized void restoreDatabase(Path backupSource) throws IOException {
        if (!Files.exists(backupSource)) {
            throw new IOException("Backup file does not exist: " + backupSource);
        }
        Files.copy(backupSource, Path.of(dbFilePath), StandardCopyOption.REPLACE_EXISTING);
        initializeSchema();
    }

    public synchronized int purgeEventsOlderThanHours(int hours) {
        String cutoff = Instant.now().minusSeconds(Math.max(1, hours) * 3600L).toString();
        String sql = "DELETE FROM network_events WHERE timestamp < ?;";
        try (Connection conn = getConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, cutoff);
            return ps.executeUpdate();
        } catch (SQLException e) {
            return 0;
        }
    }

    public synchronized int enforceMaxEventRows(int maxRows) {
        String sql = """
                DELETE FROM network_events
                WHERE id NOT IN (
                    SELECT id FROM network_events ORDER BY timestamp DESC LIMIT ?
                );
                """;
        try (Connection conn = getConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, Math.max(100, maxRows));
            return ps.executeUpdate();
        } catch (SQLException e) {
            return 0;
        }
    }
}
