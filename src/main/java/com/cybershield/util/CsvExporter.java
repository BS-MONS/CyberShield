package com.cybershield.util;

import com.cybershield.model.NetworkEvent;
import com.cybershield.model.SecurityAlert;

import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

public final class CsvExporter {

    private CsvExporter() {
    }

    public static void exportEvents(Path targetFile, List<NetworkEvent> events) throws IOException {
        try (BufferedWriter writer = Files.newBufferedWriter(targetFile, StandardCharsets.UTF_8)) {
            writer.write("id,timestamp,source_ip,destination_ip,source_host,port,event_type,bytes_transferred,risk_score,suspicious,tags,details");
            writer.newLine();
            for (NetworkEvent e : events) {
                writer.write(String.join(",",
                        escape(e.getId()),
                        escape(TimeUtils.formatFull(e.getTimestamp())),
                        escape(e.getSourceIp()),
                        escape(e.getDestinationIp()),
                        escape(e.getSourceHost()),
                        String.valueOf(e.getPort()),
                        escape(e.getEventType().name()),
                        String.valueOf(e.getBytesTransferred()),
                        String.valueOf(e.getRiskScore()),
                        String.valueOf(e.isSuspicious()),
                        escape(String.join(";", e.getPayloadTags())),
                        escape(e.getDetails())
                ));
                writer.newLine();
            }
        }
    }

    public static void exportAlertsReport(
            Path targetFile,
            List<SecurityAlert> alerts,
            Map<String, Double> topSuspiciousIps) throws IOException {
        try (BufferedWriter writer = Files.newBufferedWriter(targetFile, StandardCharsets.UTF_8)) {
            writer.write("section,timestamp_or_ip,threat_type_or_metric,severity,risk_score,related_events,blocked,description");
            writer.newLine();
            for (SecurityAlert alert : alerts) {
                writer.write(String.join(",",
                        "ALERT",
                        escape(TimeUtils.formatFull(alert.getTimestamp())),
                        escape(alert.getThreatType()),
                        escape(alert.getSeverity().name()),
                        String.valueOf(alert.getRiskScore()),
                        String.valueOf(alert.getRelatedEventCount()),
                        String.valueOf(alert.isBlocked()),
                        escape(alert.getDescription() + " [" + alert.getSourceIp() + "]")
                ));
                writer.newLine();
            }
            for (Map.Entry<String, Double> entry : topSuspiciousIps.entrySet()) {
                writer.write(String.join(",",
                        "TOP_SUSPICIOUS_IP",
                        escape(entry.getKey()),
                        "AGGREGATE_RISK_SCORE",
                        "N/A",
                        String.format("%.2f", entry.getValue()),
                        "N/A",
                        "N/A",
                        "Ranked by Stream analytics"
                ));
                writer.newLine();
            }
        }
    }

    private static String escape(String value) {
        if (value == null) {
            return "";
        }
        String sanitized = value.replace("\"", "\"\"");
        if (sanitized.contains(",") || sanitized.contains("\"") || sanitized.contains("\n")) {
            return "\"" + sanitized + "\"";
        }
        return sanitized;
    }
}
