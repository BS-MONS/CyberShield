package com.cybershield.analytics;

import com.cybershield.model.BenchmarkResult;
import com.cybershield.model.EventType;
import com.cybershield.model.NetworkEvent;
import com.cybershield.streams.StreamAnalyticsService;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class StreamAnalyticsTest {

    private final StreamAnalyticsService analytics = new StreamAnalyticsService();

    private List<NetworkEvent> createSampleEvents() {
        NetworkEvent e1 = NetworkEvent.create("172.16.1.10", "10.0.10.10", "H1", 22,
                EventType.AUTH_FAILURE, 1000, List.of("ssh", "brute-force"), "fail 1");
        e1.setRiskScore(75);
        e1.setSuspicious(true);

        NetworkEvent e2 = NetworkEvent.create("172.16.1.10", "10.0.10.10", "H1", 22,
                EventType.AUTH_FAILURE, 1500, List.of("ssh", "brute-force"), "fail 2");
        e2.setRiskScore(85);
        e2.setSuspicious(true);

        NetworkEvent e3 = NetworkEvent.create("172.16.1.20", "10.0.10.20", "H2", 80,
                EventType.PORT_SCAN, 500, List.of("syn-scan", "recon"), "scan");
        e3.setRiskScore(65);
        e3.setSuspicious(true);

        NetworkEvent e4 = NetworkEvent.create("192.168.1.5", "10.0.10.30", "H3", 443,
                EventType.HTTP_REQUEST, 4096, List.of("tls", "internal"), "ok");
        e4.setRiskScore(5);
        e4.setSuspicious(false);

        return List.of(e1, e2, e3, e4);
    }

    @Test
    void groupsAndPartitionsEventsCorrectly() {
        List<NetworkEvent> events = createSampleEvents();

        Map<EventType, Long> byType = analytics.groupEventsByType(events);
        assertEquals(2L, byType.get(EventType.AUTH_FAILURE));
        assertEquals(1L, byType.get(EventType.PORT_SCAN));
        assertEquals(1L, byType.get(EventType.HTTP_REQUEST));

        Map<Boolean, List<NetworkEvent>> partitioned = analytics.partitionSuspiciousEvents(events);
        assertEquals(3, partitioned.get(true).size());
        assertEquals(1, partitioned.get(false).size());
    }

    @Test
    void reducesBytesAndFlattensTagsAndRanksIps() {
        List<NetworkEvent> events = createSampleEvents();

        long suspiciousBytes = analytics.calculateSuspiciousBytesTransferred(events);
        assertEquals(3000L, suspiciousBytes);

        LinkedHashMap<String, Long> topTags = analytics.topPayloadTags(events, 5);
        assertEquals(2L, topTags.get("ssh"));
        assertEquals(2L, topTags.get("brute-force"));

        LinkedHashMap<String, Double> topIps = analytics.rankTopSuspiciousIps(events, 5);
        List<String> orderedKeys = new ArrayList<>(topIps.keySet());
        assertEquals("172.16.1.10", orderedKeys.get(0));
        assertEquals(160.0, topIps.get("172.16.1.10"));
    }

    @Test
    void parallelStreamBenchmarkMatchesSequentialOnTenThousandEvents() {
        List<NetworkEvent> largeDataset = new ArrayList<>(10_500);
        for (int i = 0; i < 10_500; i++) {
            NetworkEvent ev = NetworkEvent.create(
                    "192.168.1." + (i % 200 + 1),
                    "10.0.10.10",
                    "HOST-" + (i % 10),
                    443,
                    i % 4 == 0 ? EventType.PORT_SCAN : EventType.HTTP_REQUEST,
                    1024L + (i % 5000),
                    List.of("tag-" + (i % 5)),
                    "bench"
            );
            ev.setRiskScore(i % 4 == 0 ? 70 : 10);
            ev.setSuspicious(i % 4 == 0);
            largeDataset.add(ev);
        }

        BenchmarkResult result = analytics.runStreamBenchmark(largeDataset);
        assertEquals(10_500, result.eventCount());
        assertEquals(result.sequentialSuspiciousCount(), result.parallelSuspiciousCount());
        assertTrue(result.sequentialTimeMs() >= 0.0);
        assertTrue(result.parallelTimeMs() >= 0.0);
    }
}
