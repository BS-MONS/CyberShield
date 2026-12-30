package com.cybershield.repository;

import com.cybershield.model.SecurityAlert;
import com.cybershield.model.ThreatSeverity;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

public class AlertRepository {

    private final DatabaseManager dbManager;

    public AlertRepository(DatabaseManager dbManager) {
        this.dbManager = dbManager;
    }

    public synchronized void save(SecurityAlert alert) {
        String sql = """
                INSERT OR REPLACE INTO security_alerts
                (id, timestamp, source_ip, threat_type, severity, risk_score, description, related_event_count, acknowledged, blocked)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """;
        try (Connection conn = dbManager.getConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, alert.getId());
            ps.setString(2, alert.getTimestamp().toString());
            ps.setString(3, alert.getSourceIp());
            ps.setString(4, alert.getThreatType());
            ps.setString(5, alert.getSeverity().name());
            ps.setInt(6, alert.getRiskScore());
            ps.setString(7, alert.getDescription());
            ps.setInt(8, alert.getRelatedEventCount());
            ps.setInt(9, alert.isAcknowledged() ? 1 : 0);
            ps.setInt(10, alert.isBlocked() ? 1 : 0);
            ps.executeUpdate();
        } catch (SQLException e) {
            System.err.println("[AlertRepository] Save error: " + e.getMessage());
        }
    }

    public List<SecurityAlert> findAll() {
        List<SecurityAlert> list = new ArrayList<>();
        String sql = "SELECT * FROM security_alerts ORDER BY timestamp DESC";
        try (Connection conn = dbManager.getConnection();
             Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery(sql)) {
            while (rs.next()) {
                list.add(new SecurityAlert(
                        rs.getString("id"),
                        Instant.parse(rs.getString("timestamp")),
                        rs.getString("source_ip"),
                        rs.getString("threat_type"),
                        ThreatSeverity.valueOf(rs.getString("severity")),
                        rs.getInt("risk_score"),
                        rs.getString("description"),
                        rs.getInt("related_event_count"),
                        rs.getInt("acknowledged") == 1,
                        rs.getInt("blocked") == 1
                ));
            }
        } catch (SQLException e) {
            System.err.println("[AlertRepository] Query error: " + e.getMessage());
        }
        return list;
    }

    public synchronized void updateBlockedByIp(String ipAddress, boolean blocked) {
        String sql = "UPDATE security_alerts SET blocked = ? WHERE source_ip = ?";
        try (Connection conn = dbManager.getConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, blocked ? 1 : 0);
            ps.setString(2, ipAddress);
            ps.executeUpdate();
        } catch (SQLException e) {
            System.err.println("[AlertRepository] Update blocked error: " + e.getMessage());
        }
    }
}
