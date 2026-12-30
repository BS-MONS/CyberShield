package com.cybershield.repository;

import com.cybershield.model.EventType;
import com.cybershield.model.NetworkEvent;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

public class EventRepository {

    private final DatabaseManager dbManager;

    public EventRepository(DatabaseManager dbManager) {
        this.dbManager = dbManager;
    }

    public synchronized void save(NetworkEvent event) {
        String sql = """
                INSERT OR REPLACE INTO network_events
                (id, timestamp, source_ip, destination_ip, source_host, port, event_type, bytes_transferred, risk_score, suspicious, tags, details)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """;
        for (int attempt = 1; attempt <= 3; attempt++) {
            try (Connection conn = dbManager.getConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
                bindEvent(ps, event);
                ps.executeUpdate();
                return;
            } catch (SQLException e) {
                if (attempt == 3) {
                    System.err.println("[EventRepository] Save failed after retries: " + e.getMessage());
                }
            }
        }
    }

    public synchronized void saveBatch(List<NetworkEvent> events) {
        if (events == null || events.isEmpty()) {
            return;
        }
        String sql = """
                INSERT OR REPLACE INTO network_events
                (id, timestamp, source_ip, destination_ip, source_host, port, event_type, bytes_transferred, risk_score, suspicious, tags, details)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """;
        try (Connection conn = dbManager.getConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
            conn.setAutoCommit(false);
            for (NetworkEvent event : events) {
                bindEvent(ps, event);
                ps.addBatch();
            }
            ps.executeBatch();
            conn.commit();
        } catch (SQLException e) {
            System.err.println("[EventRepository] Batch save error: " + e.getMessage());
        }
    }

    public List<NetworkEvent> findRecent(int limit) {
        List<NetworkEvent> results = new ArrayList<>();
        String sql = "SELECT * FROM network_events ORDER BY timestamp DESC LIMIT ?";
        try (Connection conn = dbManager.getConnection(); PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, limit);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    String tagsRaw = rs.getString("tags");
                    List<String> tags = (tagsRaw == null || tagsRaw.isBlank())
                            ? List.of()
                            : Arrays.asList(tagsRaw.split(";"));
                    results.add(new NetworkEvent(
                            rs.getString("id"),
                            Instant.parse(rs.getString("timestamp")),
                            rs.getString("source_ip"),
                            rs.getString("destination_ip"),
                            rs.getString("source_host"),
                            rs.getInt("port"),
                            EventType.valueOf(rs.getString("event_type")),
                            rs.getLong("bytes_transferred"),
                            tags,
                            rs.getString("details"),
                            rs.getInt("risk_score"),
                            rs.getInt("suspicious") == 1
                    ));
                }
            }
        } catch (SQLException e) {
            System.err.println("[EventRepository] Query error: " + e.getMessage());
        }
        return results;
    }

    public long count() {
        String sql = "SELECT COUNT(*) FROM network_events";
        try (Connection conn = dbManager.getConnection();
             Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery(sql)) {
            if (rs.next()) {
                return rs.getLong(1);
            }
        } catch (SQLException e) {
            System.err.println("[EventRepository] Count error: " + e.getMessage());
        }
        return 0L;
    }

    private void bindEvent(PreparedStatement ps, NetworkEvent event) throws SQLException {
        ps.setString(1, event.getId());
        ps.setString(2, event.getTimestamp().toString());
        ps.setString(3, event.getSourceIp());
        ps.setString(4, event.getDestinationIp());
        ps.setString(5, event.getSourceHost());
        ps.setInt(6, event.getPort());
        ps.setString(7, event.getEventType().name());
        ps.setLong(8, event.getBytesTransferred());
        ps.setInt(9, event.getRiskScore());
        ps.setInt(10, event.isSuspicious() ? 1 : 0);
        ps.setString(11, String.join(";", event.getPayloadTags()));
        ps.setString(12, event.getDetails());
    }
}
