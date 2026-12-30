package com.cybershield.util;

import com.cybershield.ai.ModelEvaluationResult;
import com.cybershield.ai.SecurityIncident;
import com.cybershield.model.DashboardSnapshot;
import com.cybershield.model.NetworkEvent;
import com.cybershield.model.SecurityAlert;
import com.cybershield.model.SystemMetricsSnapshot;
import com.cybershield.service.CyberShieldService;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.PDPageContentStream;
import org.apache.pdfbox.pdmodel.common.PDRectangle;
import org.apache.pdfbox.pdmodel.font.PDType1Font;
import org.apache.pdfbox.pdmodel.font.Standard14Fonts;

import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;

public final class ReportGeneratorService {

    private ReportGeneratorService() {
    }

    public static String buildExecutiveSummaryText(CyberShieldService service) {
        DashboardSnapshot snap = service.captureDashboardSnapshot();
        SystemMetricsSnapshot sys = service.captureSystemMetrics();
        List<SecurityIncident> incidents = service.getPrioritizedIncidents();
        List<ModelEvaluationResult> mlEvals = service.getMlLabService().getLastEvaluations();

        StringBuilder sb = new StringBuilder();
        sb.append("CYBERSHIELD SOC - EXECUTIVE SECURITY REPORT\n");
        sb.append("Generated At: ").append(TimeUtils.formatFull(Instant.now())).append("\n");
        sb.append("====================================================================\n\n");

        sb.append("1. EXECUTIVE SUMMARY\n");
        sb.append(String.format("   - Total Network Events    : %,d (Suspicious: %,d)%n", snap.totalEvents(), snap.suspiciousEvents()));
        sb.append(String.format("   - Security Alerts         : %,d (Deduplicated: %,d)%n", snap.detectedThreats(), service.getDeduplicatedAlertCount()));
        sb.append(String.format("   - Open Incidents          : %d%n", incidents.size()));
        sb.append(String.format("   - Blocked IP Addresses    : %d%n", snap.blockedIpCount()));
        sb.append(String.format("   - Simulation Scenario     : %s%n%n", service.getSimulationScenario().getDisplayName()));

        sb.append("2. SYSTEM & CONCURRENCY PERFORMANCE\n");
        sb.append(String.format("   - Active CyberShield Threads : %d%n", snap.activeThreads()));
        sb.append(String.format("   - Processing Speed           : %.1f events/sec%n", snap.eventsPerSecond()));
        sb.append(String.format("   - Avg / Max Latency          : %.1f us / %.1f us%n", sys.avgProcessingLatencyMicros(), sys.maxProcessingLatencyMicros()));
        sb.append(String.format("   - JVM CPU / Heap             : %.1f%% / %d MB of %d MB%n%n", sys.cpuLoadPercent(), sys.heapUsedMb(), sys.heapMaxMb()));

        sb.append("3. AI & MACHINE LEARNING PERFORMANCE\n");
        if (mlEvals.isEmpty()) {
            sb.append("   - Models not yet evaluated in ML Lab.\n");
        } else {
            for (ModelEvaluationResult r : mlEvals) {
                sb.append(String.format("   - %-28s | Acc: %.1f%% | Prec: %.1f%% | Rec: %.1f%% | F1: %.1f%%%n",
                        r.modelName(), r.accuracy() * 100, r.precision() * 100, r.recall() * 100, r.f1Score() * 100));
            }
        }
        sb.append("\n4. TOP CORRELATED INCIDENTS\n");
        if (incidents.isEmpty()) {
            sb.append("   - No active incidents.\n");
        } else {
            incidents.stream().limit(8).forEach(inc ->
                    sb.append(String.format("   - [%s] %s | IP: %s | Risk: %d | Status: %s | %s%n",
                            inc.getPriority(), inc.getId(), inc.getSourceIp(), inc.getMaxRiskScore(),
                            inc.getStatus(), inc.getRecommendedAction())));
        }

        sb.append("\n5. SECURITY RECOMMENDATIONS\n");
        sb.append("   - Enforce automatic IP containment above risk threshold ").append(service.getConfig().getAutoBlockRiskThreshold()).append(".\n");
        sb.append("   - Retrain Logistic Regression & Naive Bayes models periodically when new traffic patterns emerge.\n");
        sb.append("   - Review isolated devices and expired IP blocks in the Incident Investigation Workspace.\n");
        return sb.toString();
    }

    public static void exportPdfReport(Path targetFile, CyberShieldService service) throws IOException {
        String text = buildExecutiveSummaryText(service);
        String[] lines = text.split("\n");

        try (PDDocument doc = new PDDocument()) {
            PDPage page = new PDPage(PDRectangle.A4);
            doc.addPage(page);
            PDType1Font font = new PDType1Font(Standard14Fonts.FontName.COURIER);

            PDPageContentStream cs = new PDPageContentStream(doc, page);
            cs.setFont(font, 9.5f);
            cs.beginText();
            cs.newLineAtOffset(40, 790);

            int linesOnPage = 0;
            for (String line : lines) {
                String safeLine = line.replace("\r", "");
                if (safeLine.length() > 95) {
                    safeLine = safeLine.substring(0, 95);
                }
                if (linesOnPage >= 52) {
                    cs.endText();
                    cs.close();
                    page = new PDPage(PDRectangle.A4);
                    doc.addPage(page);
                    cs = new PDPageContentStream(doc, page);
                    cs.setFont(font, 9.5f);
                    cs.beginText();
                    cs.newLineAtOffset(40, 790);
                    linesOnPage = 0;
                }
                cs.showText(safeLine);
                cs.newLineAtOffset(0, -14);
                linesOnPage++;
            }
            cs.endText();
            cs.close();
            doc.save(targetFile.toFile());
        }
    }

    public static void exportJsonEvents(Path targetFile, List<NetworkEvent> events) throws IOException {
        try (BufferedWriter writer = Files.newBufferedWriter(targetFile, StandardCharsets.UTF_8)) {
            writer.write("[\n");
            for (int i = 0; i < events.size(); i++) {
                NetworkEvent e = events.get(i);
                writer.write(String.format(
                        "  {\"id\":\"%s\",\"timestamp\":\"%s\",\"sourceIp\":\"%s\",\"destinationIp\":\"%s\",\"host\":\"%s\",\"port\":%d,\"eventType\":\"%s\",\"bytes\":%d,\"riskScore\":%d,\"suspicious\":%b}",
                        jsonEsc(e.getId()), jsonEsc(e.getTimestamp().toString()),
                        jsonEsc(e.getSourceIp()), jsonEsc(e.getDestinationIp()),
                        jsonEsc(e.getSourceHost()), e.getPort(), e.getEventType().name(),
                        e.getBytesTransferred(), e.getRiskScore(), e.isSuspicious()
                ));
                if (i < events.size() - 1) writer.write(",");
                writer.write("\n");
            }
            writer.write("]\n");
        }
    }

    public static void exportJsonReport(Path targetFile, CyberShieldService service) throws IOException {
        DashboardSnapshot snap = service.captureDashboardSnapshot();
        List<SecurityAlert> alerts = service.getAlerts();
        try (BufferedWriter writer = Files.newBufferedWriter(targetFile, StandardCharsets.UTF_8)) {
            writer.write("{\n");
            writer.write("  \"generatedAt\": \"" + Instant.now() + "\",\n");
            writer.write("  \"totalEvents\": " + snap.totalEvents() + ",\n");
            writer.write("  \"suspiciousEvents\": " + snap.suspiciousEvents() + ",\n");
            writer.write("  \"detectedThreats\": " + snap.detectedThreats() + ",\n");
            writer.write("  \"blockedIpCount\": " + snap.blockedIpCount() + ",\n");
            writer.write("  \"eventsPerSecond\": " + String.format(java.util.Locale.US, "%.2f", snap.eventsPerSecond()) + ",\n");
            writer.write("  \"recentAlertsCount\": " + alerts.size() + "\n");
            writer.write("}\n");
        }
    }

    private static String jsonEsc(String s) {
        return s == null ? "" : s.replace("\\", "\\\\").replace("\"", "\\\"");
    }
}
