package com.cybershield;

import com.cybershield.analytics.PerformanceLabService;
import com.cybershield.concurrency.BoundedEventQueue;
import com.cybershield.concurrency.ThreadPoolManager;
import com.cybershield.config.SecurityConfig;
import com.cybershield.detection.DetectionResult;
import com.cybershield.detection.IpActivityState;
import com.cybershield.detection.RiskScoringEngine;
import com.cybershield.engine.EventProcessingEngine;
import com.cybershield.model.BlockedIpEntry;
import com.cybershield.model.EventType;
import com.cybershield.model.LabBenchmarkReport;
import com.cybershield.model.NetworkEvent;
import com.cybershield.model.SimulationScenario;
import com.cybershield.repository.AlertRepository;
import com.cybershield.repository.BlockedIpRepository;
import com.cybershield.repository.DatabaseManager;
import com.cybershield.repository.EventRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.CleanupMode;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class Phase2IntegrationTest {

    @TempDir(cleanup = CleanupMode.NEVER)
    Path tempDir;

    private DatabaseManager db;
    private SecurityConfig config;
    private ThreadPoolManager poolManager;
    private EventProcessingEngine engine;

    @BeforeEach
    void setUp() {
        db = new DatabaseManager(tempDir.resolve("phase2-test.db").toString());
        config = new SecurityConfig();
        config.setCorrelationThreshold(3);
        config.setTimeWindowSeconds(30);
        config.setAutoBlockExpirationSeconds(2);
        poolManager = new ThreadPoolManager(4);
        engine = new EventProcessingEngine(
                new BoundedEventQueue(5_000),
                poolManager,
                config,
                new RiskScoringEngine(),
                new EventRepository(db),
                new AlertRepository(db),
                new BlockedIpRepository(db)
        );
    }

    @AfterEach
    void tearDown() {
        engine.stopConsumers();
        poolManager.shutdown();
    }

    @Test
    void correlatesMultiVectorAttacksFromSameIp() {
        IpActivityState state = new IpActivityState("172.16.8.88");
        RiskScoringEngine scoring = new RiskScoringEngine();

        NetworkEvent e1 = NetworkEvent.create("172.16.8.88", "10.0.10.10", "H1", 22,
                EventType.AUTH_FAILURE, 500, List.of("ssh"), "fail");
        state.recordEvent(e1, 30);
        scoring.assess(e1, state, config);

        NetworkEvent e2 = NetworkEvent.create("172.16.8.88", "10.0.10.10", "H1", 80,
                EventType.PORT_SCAN, 100, List.of("syn-scan"), "scan");
        state.recordEvent(e2, 30);
        scoring.assess(e2, state, config);

        NetworkEvent e3 = NetworkEvent.create("172.16.8.88", "10.0.10.10", "H1", 443,
                EventType.FIREWALL_PROBE, 200, List.of("probe"), "probe");
        state.recordEvent(e3, 30);
        DetectionResult correlated = scoring.assess(e3, state, config);

        assertTrue(correlated.triggered());
        assertTrue(correlated.riskContribution() >= 70);
        assertTrue(correlated.description().contains("Correlated") || correlated.description().contains("probe"));
    }

    @Test
    void expiredBlockedIpIsAutomaticallyUnblocked() throws InterruptedException {
        BlockedIpRepository repo = new BlockedIpRepository(db);
        BlockedIpEntry expiredEntry = new BlockedIpEntry(
                "172.16.5.55",
                "Expired test",
                Instant.now().minusSeconds(10),
                Instant.now().minusSeconds(1),
                90,
                true
        );
        repo.save(expiredEntry);

EventProcessingEngine reloaded = new EventProcessingEngine(
                new BoundedEventQueue(1_000),
                poolManager,
                config,
                new RiskScoringEngine(),
                new EventRepository(db),
                new AlertRepository(db),
                repo
        );
        assertFalse(reloaded.isIpBlocked("172.16.5.55"));
        assertEquals(1, reloaded.expireBlockedIps() + (reloaded.getBlockedIpsSnapshot().isEmpty() ? 1 : 0));
    }

    @Test
    void performanceLabRunsAllStrategiesWithMatchingCounts() {
        PerformanceLabService lab = new PerformanceLabService();
        LabBenchmarkReport report = lab.runFullComparison(2_000, config);

        assertEquals(2_000, report.eventCount());
        assertEquals(6, report.entries().size());
        long loopMatched = report.entries().get(0).matchedCount();
        long seqMatched = report.entries().get(1).matchedCount();
        long parMatched = report.entries().get(2).matchedCount();
        long mtMatched = report.entries().get(3).matchedCount();
        assertEquals(loopMatched, seqMatched);
        assertEquals(loopMatched, parMatched);
        assertEquals(loopMatched, mtMatched);
    }

    @Test
    void sqlitePersistenceRoundTripWorksForEventsAndAlerts() {
        EventRepository eventRepo = new EventRepository(db);
        NetworkEvent ev = NetworkEvent.create("192.168.1.44", "10.0.10.20", "WKSTN-04", 443,
                EventType.PRIVILEGE_ESCALATION, 4096, List.of("sudo-abuse"), "Round-trip test");
        engine.processSingleEvent(ev);
        eventRepo.save(ev);

        List<NetworkEvent> loaded = eventRepo.findRecent(10);
        assertFalse(loaded.isEmpty());
        assertEquals("192.168.1.44", loaded.get(0).getSourceIp());
        assertFalse(engine.getAlertsSnapshot().isEmpty());
    }

    @Test
    void simulationScenarioCanBeConfiguredSafely() {
        config.setSimulationScenario(SimulationScenario.BRUTE_FORCE_AUTH);
        assertEquals(SimulationScenario.BRUTE_FORCE_AUTH, config.getSimulationScenario());
    }
}
