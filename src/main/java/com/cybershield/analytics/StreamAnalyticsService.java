package com.cybershield.analytics;

import com.cybershield.model.BenchmarkResult;
import com.cybershield.model.EventType;
import com.cybershield.model.NetworkEvent;
import com.cybershield.model.SecurityAlert;
import com.cybershield.model.ThreatSeverity;

import java.time.Instant;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import java.util.stream.Stream;

public class StreamAnalyticsService {

    public Map<EventType, Long> groupEventsByType(List<NetworkEvent> events) {
        return events.stream()
                .collect(Collectors.groupingBy(NetworkEvent::getEventType, Collectors.counting()));
    }

    public Map<Boolean, List<NetworkEvent>> partitionSuspiciousEvents(List<NetworkEvent> events) {
        return events.stream()
                .collect(Collectors.partitioningBy(NetworkEvent::isSuspicious));
    }

    public Map<ThreatSeverity, Long> groupAlertsBySeverity(List<SecurityAlert> alerts) {
        return alerts.stream()
                .collect(Collectors.groupingBy(SecurityAlert::getSeverity, Collectors.counting()));
    }

    public long calculateSuspiciousBytesTransferred(List<NetworkEvent> events) {
        return events.stream()
                .filter(NetworkEvent::isSuspicious)
                .map(NetworkEvent::getBytesTransferred)
                .reduce(0L, Long::sum);
    }

    public LinkedHashMap<String, Long> topPayloadTags(List<NetworkEvent> events, int limit) {
        Map<String, Long> tagCounts = events.stream()
                .flatMap(e -> e.getPayloadTags().stream())
                .collect(Collectors.groupingBy(tag -> tag, Collectors.counting()));
        return sortTopEntries(tagCounts, limit);
    }

    public LinkedHashMap<String, Double> rankTopSuspiciousIps(List<NetworkEvent> events, int limit) {
        Map<String, Double> riskByIp = events.stream()
                .filter(e -> e.getRiskScore() >= 30)
                .collect(Collectors.toMap(
                        NetworkEvent::getSourceIp,
                        e -> (double) e.getRiskScore(),
                        Double::sum
                ));
        return sortTopEntries(riskByIp, limit);
    }

    private <V extends Comparable<V>> LinkedHashMap<String, V> sortTopEntries(Map<String, V> map, int limit) {
        return map.entrySet().stream()
                .sorted(Map.Entry.<String, V>comparingByValue(Comparator.reverseOrder()))
                .limit(limit)
                .collect(Collectors.toMap(
                        Map.Entry::getKey,
                        Map.Entry::getValue,
                        (a, b) -> a,
                        LinkedHashMap::new
                ));
    }

    public BenchmarkResult runStreamBenchmark(List<NetworkEvent> events) {
        if (events == null || events.isEmpty()) {
            return new BenchmarkResult(Instant.now(), 0, 0.0, 0.0, 1.0, 0, 0, 0.0);
        }

        events.stream().filter(NetworkEvent::isSuspicious).count();

        long seqStart = System.nanoTime();
        long seqCount = countHighRisk(events, false);
        double seqScore = sumWeightedRisk(events, false);
        long seqEnd = System.nanoTime();

        long parStart = System.nanoTime();
        long parCount = countHighRisk(events, true);
        double parScore = sumWeightedRisk(events, true);
        long parEnd = System.nanoTime();

        double seqMs = (seqEnd - seqStart) / 1_000_000.0;
        double parMs = (parEnd - parStart) / 1_000_000.0;
        double speedup = parMs > 0 ? seqMs / parMs : 1.0;

        return new BenchmarkResult(
                Instant.now(),
                events.size(),
                seqMs,
                parMs,
                speedup,
                seqCount,
                parCount,
                (seqScore + parScore) / 2.0
        );
    }

    private long countHighRisk(List<NetworkEvent> events, boolean parallel) {
        Stream<NetworkEvent> stream = parallel ? events.parallelStream() : events.stream();
        return stream.filter(e -> e.getRiskScore() >= 40)
                .mapToLong(this::computeWeightedMetric)
                .count();
    }

    private double sumWeightedRisk(List<NetworkEvent> events, boolean parallel) {
        Stream<NetworkEvent> stream = parallel ? events.parallelStream() : events.stream();
        return stream.filter(NetworkEvent::isSuspicious)
                .map(e -> (double) e.getRiskScore() * Math.log1p(e.getBytesTransferred()))
                .reduce(0.0, Double::sum);
    }

    private long computeWeightedMetric(NetworkEvent event) {
        double acc = event.getRiskScore();
        for (int i = 0; i < 20; i++) {
            acc = Math.sqrt(acc * acc + event.getPort() + i);
        }
        return (long) acc;
    }
}
