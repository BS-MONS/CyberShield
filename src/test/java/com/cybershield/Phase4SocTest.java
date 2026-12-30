package com.cybershield;

import com.cybershield.ai.SecurityIncident;
import com.cybershield.model.SecurityAlert;
import com.cybershield.model.ThreatSeverity;
import com.cybershield.service.CyberShieldService;
import com.cybershield.service.NotificationService;
import com.cybershield.util.GeoLocationUtil;
import com.cybershield.util.ReportGeneratorService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.CleanupMode;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

class Phase4SocTest {

    @TempDir(cleanup = CleanupMode.NEVER)
    Path tempDir;

    @Test
    void notificationServiceDeduplicatesAndTracksUnread() {
        NotificationService ns = new NotificationService();
        SecurityAlert a1 = SecurityAlert.create("172.16.1.10", "Port Scan", 75, "Scan 1", 1, false);
        SecurityAlert a2 = SecurityAlert.create("172.16.1.10", "Port Scan", 80, "Scan 2", 2, false);

        assertNotNull(ns.publishFromAlert(a1));
        assertNull(ns.publishFromAlert(a2)); 
        assertEquals(1, ns.getUnreadCount());

        ns.markAllRead();
        assertEquals(0, ns.getUnreadCount());
    }

    @Test
    void geoLocationMapsSimulatedIpsDeterministically() {
        GeoLocationUtil.GeoPoint dc = GeoLocationUtil.resolveIp("10.0.10.10");
        assertEquals("MA", dc.countryCode());

        GeoLocationUtil.GeoPoint ext = GeoLocationUtil.resolveIp("172.16.2.55");
        assertNotNull(ext.countryCode());
        assertEquals(ext, GeoLocationUtil.resolveIp("172.16.2.55"));
    }

    @Test
    void incidentSupportsNotesPriorityAndStatus() {
        SecurityIncident inc = new SecurityIncident("172.16.3.1", "Brute Force", ThreatSeverity.HIGH, 82, "Block IP");
        inc.setPriority("P1-CRITICAL");
        inc.setStatus("INVESTIGATING");
        inc.addInvestigationNote("Verified repeated SSH attempts.");

        assertEquals("P1-CRITICAL", inc.getPriority());
        assertEquals("INVESTIGATING", inc.getStatus());
        assertEquals(1, inc.getInvestigationNotesSnapshot().size());
    }

    @Test
    void reportGeneratorExportsPdfAndJson() throws Exception {
        CyberShieldService service = new CyberShieldService(tempDir.resolve("report-test.db").toString());
        try {
            service.blockIp("172.16.9.10", "Report test", 88);
            Path pdf = tempDir.resolve("exec-report.pdf");
            Path json = tempDir.resolve("exec-report.json");

            ReportGeneratorService.exportPdfReport(pdf, service);
            ReportGeneratorService.exportJsonReport(json, service);

            assertTrue(Files.exists(pdf));
            assertTrue(Files.size(pdf) > 500);
            assertTrue(Files.exists(json));
            assertTrue(Files.readString(json).contains("blockedIpCount"));
        } finally {
            service.shutdown();
        }
    }
}
