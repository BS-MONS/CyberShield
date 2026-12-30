package com.cybershield.detection;

import com.cybershield.config.SecurityConfig;
import com.cybershield.model.EventType;
import com.cybershield.model.NetworkEvent;
import com.cybershield.model.ThreatSeverity;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class ThreatDetectionTest {

    private SecurityConfig config;
    private RiskScoringEngine scoringEngine;

    @BeforeEach
    void setUp() {
        config = new SecurityConfig();
        config.setFailedAuthThreshold(4);
        config.setAbnormalTrafficBytesThreshold(200_000L);
        config.setPortScanThreshold(3);
        scoringEngine = new RiskScoringEngine();
    }

    @Test
    void detectsRepeatedFailedAuthentications() {
        IpActivityState state = new IpActivityState("172.16.1.50");
        DetectionResult lastResult = DetectionResult.none();

        for (int i = 0; i < 5; i++) {
            NetworkEvent ev = NetworkEvent.create(
                    "172.16.1.50", "10.0.10.10", "WKSTN-01", 22,
                    EventType.AUTH_FAILURE, 512, List.of("ssh", "auth-fail"), "Failed SSH"
            );
            state.recordEvent(ev);
            lastResult = scoringEngine.assess(ev, state, config);
        }

        assertTrue(lastResult.triggered());
        assertEquals("Brute-Force Authentication", lastResult.threatType());
        assertTrue(lastResult.riskContribution() >= 55);
        assertEquals(ThreatSeverity.fromScore(lastResult.riskContribution()),
                lastResult.riskContribution() >= 60 ? ThreatSeverity.HIGH : ThreatSeverity.MEDIUM);
    }

    @Test
    void detectsAbnormalTrafficVolume() {
        IpActivityState state = new IpActivityState("172.16.2.10");
        NetworkEvent spike = NetworkEvent.create(
                "172.16.2.10", "10.0.10.20", "WKSTN-02", 443,
                EventType.DATA_TRANSFER, 650_000L, List.of("exfiltration"), "Large upload"
        );
        state.recordEvent(spike);
        DetectionResult result = scoringEngine.assess(spike, state, config);

        assertTrue(result.triggered());
        assertEquals("Critical Data Exfiltration", result.threatType());
        assertTrue(spike.isSuspicious());
        assertTrue(spike.getRiskScore() >= 85);
        assertEquals(ThreatSeverity.CRITICAL, spike.getSeverity());
    }

    @Test
    void detectsPortScanAcrossDistinctPorts() {
        IpActivityState state = new IpActivityState("172.16.3.99");
        DetectionResult result = DetectionResult.none();
        int[] ports = {21, 22, 80, 443};

        for (int port : ports) {
            NetworkEvent scan = NetworkEvent.create(
                    "172.16.3.99", "10.0.10.30", "WKSTN-03", port,
                    EventType.PORT_SCAN, 128, List.of("syn-scan"), "Port probe"
            );
            state.recordEvent(scan);
            result = scoringEngine.assess(scan, state, config);
        }

        assertTrue(result.triggered());
        assertEquals("Port Scan Reconnaissance", result.threatType());
        assertTrue(result.riskContribution() >= 60);
    }

    @Test
    void classifiesNormalTrafficAsLowRisk() {
        IpActivityState state = new IpActivityState("192.168.1.25");
        NetworkEvent normal = NetworkEvent.create(
                "192.168.1.25", "10.0.10.30", "WKSTN-04", 443,
                EventType.HTTP_REQUEST, 2_048, List.of("tls", "internal"), "Normal HTTPS"
        );
        state.recordEvent(normal);
        DetectionResult result = scoringEngine.assess(normal, state, config);

        assertFalse(result.triggered());
        assertFalse(normal.isSuspicious());
        assertEquals(ThreatSeverity.LOW, normal.getSeverity());
    }
}
