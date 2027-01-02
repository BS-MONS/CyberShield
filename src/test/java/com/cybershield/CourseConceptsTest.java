package com.cybershield;

import com.cybershield.analytics.CollectionRegistry;
import com.cybershield.config.SecurityConfig;
import com.cybershield.detection.AbstractThreatDetector;
import com.cybershield.detection.DetectionResult;
import com.cybershield.detection.IpActivityState;
import com.cybershield.detection.RiskScoringEngine;
import com.cybershield.detection.ThreatDetector;
import com.cybershield.exceptions.CyberShieldException;
import com.cybershield.exceptions.DatabaseAccessException;
import com.cybershield.exceptions.InvalidQueueCapacityException;
import com.cybershield.exceptions.ThreatValidationException;
import com.cybershield.model.EventType;
import com.cybershield.model.NetworkEvent;
import com.cybershield.streams.StreamAnalyticsService;
import com.cybershield.threads.BoundedEventQueue;
import com.cybershield.threads.ErrorTracker;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;
import java.util.TreeSet;

import static org.junit.jupiter.api.Assertions.*;

class CourseConceptsTest {

    @Test
    void customCheckedAndUncheckedExceptionsWork() {
        // Unchecked custom exception (extends IllegalArgumentException / RuntimeException)
        InvalidQueueCapacityException ex = assertThrows(
                InvalidQueueCapacityException.class,
                () -> new BoundedEventQueue(0)
        );
        assertEquals(0, ex.getInvalidCapacity());
        assertTrue(ex.getMessage().contains("positive"));

        // Checked custom exceptions (extends Exception)
        CyberShieldException dbEx = new DatabaseAccessException("Connection lost");
        assertEquals("DatabaseManager", dbEx.getComponent());
        assertEquals("Connection lost", dbEx.getMessage());

        // Validation exception on blank detector name
        assertThrows(ThreatValidationException.class, () -> new AbstractThreatDetector("  ", 50) {
            @Override
            protected DetectionResult analyze(NetworkEvent event, IpActivityState ipState, SecurityConfig config) {
                return DetectionResult.none();
            }
        });
    }

    @Test
    void staticCountersFinalMethodsAndErrorHashMapWork() {
        int before = ErrorTracker.getGlobalErrorCount();
        ErrorTracker tracker = new ErrorTracker();
        tracker.recordError("Engine", "Packet timeout");
        tracker.recordError("Engine", "Retry failed");
        tracker.recordError("Database", "Busy lock");

        assertEquals(before + 3, ErrorTracker.getGlobalErrorCount());
        assertEquals(2, tracker.getErrorsByComponentSnapshot().get("Engine"));
        assertEquals(1, tracker.getErrorsByComponentSnapshot().get("Database"));
        assertTrue(tracker.formatSummary().contains("Components=2"));

        int qBefore = BoundedEventQueue.getCreatedQueueCount();
        BoundedEventQueue q = new BoundedEventQueue(10);
        assertEquals(qBefore + 1, BoundedEventQueue.getCreatedQueueCount());
        assertEquals(10, q.getCapacity());
    }

    @Test
    void collectionsRegistryDemonstratesListSetTreeSetAndMap() {
        CollectionRegistry reg = new CollectionRegistry();

        NetworkEvent e1 = NetworkEvent.create("10.0.0.1", "192.168.1.10", "H1", 443,
                EventType.HTTP_REQUEST, 500, List.of("tls"), "ok");
        NetworkEvent e2 = NetworkEvent.create("10.0.0.2", "192.168.1.10", "H2", 22,
                EventType.AUTH_FAILURE, 800, List.of("ssh"), "fail");
        e2.setSuspicious(true);
        NetworkEvent e3 = NetworkEvent.create("10.0.0.2", "192.168.1.10", "H2", 80,
                EventType.HTTP_REQUEST, 300, List.of("http"), "probe");
        e3.setSuspicious(true);

        reg.register(e1);
        reg.register(e2);
        reg.register(e3);

        assertEquals(3, reg.size());
        assertEquals(2, reg.getEventCountForIp("10.0.0.2"));
        assertEquals(1, reg.getEventCountForIp("10.0.0.1"));

        // TreeSet (Red-Black Tree) keeps ports sorted ascending
        TreeSet<Integer> ports = reg.getSortedTargetPorts();
        assertEquals(List.of(22, 80, 443), List.copyOf(ports));

        // HashSet union, intersection, and difference
        assertEquals(Set.of("10.0.0.1"), reg.computeCleanIps());
        assertEquals(Set.of("10.0.0.2"), reg.computeIntersectionWithSuspicious(Set.of("10.0.0.2", "10.0.0.9")));
        assertEquals(Set.of("10.0.0.1", "10.0.0.2", "10.0.0.9"), reg.computeUnion(Set.of("10.0.0.9")));

        // Benchmark ArrayList O(n) vs HashSet O(1)
        CollectionRegistry.LookupBenchmark bench = CollectionRegistry.benchmarkListVsSetContains(1000, 500);
        assertEquals(500, bench.foundCount());
    }

    @Test
    void abstractDetectorPolymorphismAndOverridingWork() {
        AbstractThreatDetector custom = new AbstractThreatDetector("Port23Telnet", 120) {
            @Override
            public String describe() {
                return "Overridden[" + super.describe() + "]";
            }

            @Override
            protected DetectionResult analyze(NetworkEvent event, IpActivityState ipState, SecurityConfig config) {
                if (event.getPort() == 23) {
                    return new DetectionResult(true, 150, "Telnet Exposure", "Cleartext port 23");
                }
                return DetectionResult.none();
            }
        };

        assertEquals(100, custom.getBaseRiskWeight());
        assertTrue(custom.describe().startsWith("Overridden[Port23Telnet"));

        NetworkEvent telnet = NetworkEvent.create("10.0.0.5", "192.168.1.1", "H5", 23,
                EventType.FIREWALL_PROBE, 100, List.of("telnet"), "attempt");
        DetectionResult res = custom.evaluate(telnet, new IpActivityState("10.0.0.5"), new SecurityConfig());
        assertTrue(res.triggered());
        assertEquals(100, res.riskContribution());
    }

    @Test
    void functionalInterfaceLambdasAndComparatorSortWork() {
        RiskScoringEngine engine = RiskScoringEngine.createDefaultWithLambdas();
        NetworkEvent c2Event = NetworkEvent.create("172.16.0.9", "10.0.0.1", "H9", 4444,
                EventType.HTTP_REQUEST, 1024, List.of("c2"), "beacon");
        DetectionResult res = engine.assess(c2Event, new IpActivityState("172.16.0.9"), new SecurityConfig());
        assertTrue(res.triggered());
        assertTrue(res.riskContribution() >= 85);

        // Lambda filter + Comparator sort via StreamAnalyticsService
        StreamAnalyticsService streams = new StreamAnalyticsService();
        NetworkEvent low = NetworkEvent.create("10.0.0.1", "10.0.0.2", "H1", 80,
                EventType.HTTP_REQUEST, 100, List.of(), "ok");
        low.setRiskScore(10);
        NetworkEvent high = NetworkEvent.create("10.0.0.3", "10.0.0.2", "H3", 22,
                EventType.AUTH_FAILURE, 900, List.of(), "attack");
        high.setRiskScore(95);

        List<NetworkEvent> sorted = streams.sortByRiskDescending(List.of(low, high));
        assertEquals(95, sorted.get(0).getRiskScore());
        assertEquals(10, sorted.get(1).getRiskScore());

        List<NetworkEvent> filtered = streams.filterEvents(List.of(low, high), e -> e.getRiskScore() >= 50);
        assertEquals(1, filtered.size());

        // Dynamic ThreatDetector lambda added at runtime
        ThreatDetector quickRule = (ev, st, cfg) -> ev.getBytesTransferred() == 900
                ? new DetectionResult(true, 60, "Exact900", "Matched lambda")
                : DetectionResult.none();
        engine.addDetector(quickRule);
        assertTrue(engine.assess(high, new IpActivityState("10.0.0.3"), new SecurityConfig()).triggered());
    }
}
