package com.cybershield.ai;

import com.cybershield.config.SecurityConfig;
import com.cybershield.detection.HybridDetectionEngine;
import com.cybershield.detection.HybridDetectionResult;
import com.cybershield.detection.IpActivityState;
import com.cybershield.detection.RiskScoringEngine;
import com.cybershield.model.EventType;
import com.cybershield.model.NetworkEvent;
import com.cybershield.model.SecurityAlert;
import com.cybershield.model.ThreatSeverity;
import com.cybershield.service.CyberShieldService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.CleanupMode;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;

import static org.junit.jupiter.api.Assertions.*;

class Phase3AiTest {

    @TempDir(cleanup = CleanupMode.NEVER)
    Path tempDir;

    @Test
    void mlLabTrainsEvaluatesSavesAndReloadsModels() throws Exception {
        SecurityConfig config = new SecurityConfig();
        MachineLearningLabService lab = new MachineLearningLabService();

        List<ModelEvaluationResult> results = lab.trainAndEvaluateAll(1_200, 400, config);
        assertEquals(3, results.size());

        for (ModelEvaluationResult r : results) {
            assertTrue(r.accuracy() > 0.65, "Expected reasonable accuracy for " + r.modelName() + " but got " + r.accuracy());
            assertEquals(400, r.truePositives() + r.falsePositives() + r.trueNegatives() + r.falseNegatives());
        }

        Path modelFile = tempDir.resolve("test-models.ser");
        lab.saveModels(modelFile);
        lab.resetModels();
        assertFalse(lab.getLogisticModel().isTrained());

        lab.loadModels(modelFile);
        assertTrue(lab.getLogisticModel().isTrained());
        assertTrue(lab.getNaiveBayesModel().isTrained());
        assertTrue(lab.getStatisticalModel().isTrained());
    }

    @Test
    void hybridEngineFusesRuleStatisticalAndMlScores() {
        SecurityConfig config = new SecurityConfig();
        MachineLearningLabService lab = new MachineLearningLabService();
        lab.trainAndEvaluateAll(1_000, 300, config);

        HybridDetectionEngine hybrid = new HybridDetectionEngine(
                new RiskScoringEngine(), lab, new AutomatedResponseEngine());
        IpActivityState ipState = new IpActivityState("172.16.4.40");
        DeviceBehavioralProfile profile = new DeviceBehavioralProfile("172.16.4.40", "EXT-40");

        NetworkEvent attack = NetworkEvent.create("172.16.4.40", "10.0.10.10", "EXT-40", 3389,
                EventType.PRIVILEGE_ESCALATION, 12_000, List.of("sudo-abuse"), "Priv esc");
        ipState.recordEvent(attack, 30);

        HybridDetectionResult res = hybrid.evaluate(attack, ipState, profile, config);
        assertTrue(res.triggered());
        assertTrue(res.unifiedRiskScore() >= 55);
        assertTrue(res.mlScore() > 0.0);
        assertFalse(res.recommendedResponse().isBlank());
    }

    @Test
    void incidentCorrelationDeduplicatesAndPrioritizes() {
        IncidentCorrelationEngine correlator = new IncidentCorrelationEngine();
        SecurityAlert a1 = SecurityAlert.create("172.16.1.10", "Port Scan", 65, "Scan 1", 1, false);
        SecurityAlert a2 = SecurityAlert.create("172.16.1.10", "Brute Force", 90, "Auth fail", 5, true);
        SecurityAlert a3 = SecurityAlert.create("172.16.2.20", "Probe", 45, "Probe", 1, false);

        correlator.correlate(a1, "Monitor");
        correlator.correlate(a2, "Block IP");
        correlator.correlate(a3, "Log");

        assertEquals(1, correlator.getDeduplicatedAlertCount());
        List<SecurityIncident> incidents = correlator.getPrioritizedIncidents();
        assertEquals(2, incidents.size());
        assertEquals("172.16.1.10", incidents.get(0).getSourceIp());
        assertEquals(ThreatSeverity.CRITICAL, incidents.get(0).getSeverity());
    }

    @Test
    void automatedResponseIsolatesAndRestoresDevices() {
        AutomatedResponseEngine responder = new AutomatedResponseEngine();
        ConcurrentHashMap<String, DeviceBehavioralProfile> profiles = new ConcurrentHashMap<>();
        DeviceBehavioralProfile profile = new DeviceBehavioralProfile("192.168.1.99", "WKSTN-99");
        profiles.put("192.168.1.99", profile);

        responder.executeAutomatedResponse("192.168.1.99", ThreatSeverity.CRITICAL, "PrivEsc", profile, () -> {});
        assertTrue(profile.isIsolated());
        assertTrue(profile.isHighSensitivity());

        profile.restore();
        assertFalse(profile.isIsolated());
    }

    @Test
    void assistantAnswersQueriesFromRealServiceData() {
        CyberShieldService service = new CyberShieldService(tempDir.resolve("assistant.db").toString());
        try {
            service.blockIp("172.16.7.77", "Test brute force", 92);
            String answer = service.askAssistant("Why was 172.16.7.77 blocked?");
            assertTrue(answer.contains("172.16.7.77"));
            assertTrue(answer.contains("Rule-Based Analytical Assistant"));
        } finally {
            service.shutdown();
        }
    }
}
