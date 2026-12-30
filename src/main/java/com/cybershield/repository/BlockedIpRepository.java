package com.cybershield.repository;

import com.cybershield.model.BlockedIpEntry;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

public class BlockedIpRepository {

    private final DatabaseManager dbManager;

    public BlockedIpRepository(DatabaseManager dbManager) {
        this.dbManager = dbManager;
    }

    public synchronized void save(BlockedIpEntry entry) {
        String sql = """
                INSERT OR REPLACE INTO blocked_ips
                (ip_address, reason, blocked_at, expires_at, risk_score, auto_blocked)
                VALUES (?, ?, ?, ?, ?, ?)
                """;
        try (Connection conn = dbManager.getConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, entry.getIpAddress());
            ps.setString(2, entry.getReason());
            ps.setString(3, entry.getBlockedAt().toString());
            ps.setString(4, entry.getExpiresAt() != null ? entry.getExpiresAt().toString() : null);
            ps.setInt(5, entry.getRiskScore());
            ps.setInt(6, entry.isAutoBlocked() ? 1 : 0);
            ps.executeUpdate();
        } catch (SQLException e) {
            System.err.println("[BlockedIpRepository] Save error: " + e.getMessage());
        }
    }

    public synchronized void deleteByIp(String ipAddress) {
        String sql = "DELETE FROM blocked_ips WHERE ip_address = ?";
        try (Connection conn = dbManager.getConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, ipAddress);
            ps.executeUpdate();
        } catch (SQLException e) {
            System.err.println("[BlockedIpRepository] Delete error: " + e.getMessage());
        }
    }

    public List<BlockedIpEntry> findAll() {
        List<BlockedIpEntry> entries = new ArrayList<>();
        String sql = "SELECT * FROM blocked_ips ORDER BY blocked_at DESC";
        try (Connection conn = dbManager.getConnection();
             Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery(sql)) {
            while (rs.next()) {
                String expRaw = rs.getString("expires_at");
                entries.add(new BlockedIpEntry(
                        rs.getString("ip_address"),
                        rs.getString("reason"),
                        Instant.parse(rs.getString("blocked_at")),
                        expRaw != null && !expRaw.isBlank() ? Instant.parse(expRaw) : null,
                        rs.getInt("risk_score"),
                        rs.getInt("auto_blocked") == 1
                ));
            }
        } catch (SQLException e) {
            System.err.println("[BlockedIpRepository] Query error: " + e.getMessage());
        }
        return entries;
    }
}
