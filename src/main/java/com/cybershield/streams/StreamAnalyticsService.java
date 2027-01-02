package com.cybershield.streams;

import com.cybershield.model.BenchmarkResult;
import com.cybershield.model.EventType;
import com.cybershield.model.NetworkEvent;
import com.cybershield.model.SecurityAlert;
import com.cybershield.model.ThreatSeverity;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Consumer;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * Stream analytics, functional interfaces, and lambda-based sorting.
 * Note: A Java Stream is single-use; calling a second terminal operation on the
 * same Stream instance throws IllegalStateException.
 *
 * Applies course concepts:
 * - JAVA- Lambda.pdf: @FunctionalInterface, lambda filters, Comparator lambda list.sort((a,b) -> ...)
 * - JAVA- Chap1_List.pdf: ArrayList, LinkedHashMap, Map aggregations
 * - JAVA- Streams_part1.pdf: filter, map, mapToInt, distinct, sorted, limit, collect, count, forEach, min, max, average
 * - JAVA- Streams_part2.pdf: flatMap, skip, peek, ifPresent, reduce (numeric & object summary),
 *   findFirst, findAny, allMatch, anyMatch, noneMatch, groupingBy + averagingDouble/counting
 */
/**
 * Stream analytics, functional interfaces, and lambda-based sorting.
 * Applies course concepts:
 * - JAVA- Lambda.pdf: @FunctionalInterface, lambda filters, Comparator lambda list.sort((a,b) -> ...)
 * - JAVA- Chap1_List.pdf: ArrayList, LinkedHashMap, Map aggregations
 */
public class StreamAnalyticsService {

    /**
     * Aggregated summary produced by Stream.reduce(identity, accumulator).
     */
    public record RiskSummary(String label, int eventCount, int totalRisk, long totalBytes) {
        public RiskSummary merge(RiskSummary other) {
            String mergedLabel = this.label.isEmpty()
                    ? other.label
                    : (other.label.isEmpty() ? this.label : this.label + " - " + other.label);
            return new RiskSummary(
                    mergedLabel,
                    this.eventCount + other.eventCount,
                    this.totalRisk + other.totalRisk,
                    this.totalBytes + other.totalBytes
            );
        }
    }

    @FunctionalInterface
    public interface EventFilter {
        boolean test(NetworkEvent event);
    }

    @FunctionalInterface
    public interface RiskMetric {
        double compute(NetworkEvent event);
    }

    public List<NetworkEvent> filterEvents(List<NetworkEvent> events, EventFilter filter) {
        ArrayList<NetworkEvent> result = new ArrayList<>();
        if (events == null || filter == null) {
            return result;
        }
        for (NetworkEvent event : events) {
            if (filter.test(event)) {
                result.add(event);
            }
        }
        return result;
    }

    /**
     * Sorts events from highest risk to lowest using a Comparator lambda
     * (course: JAVA- Lambda.pdf p.29).
     */
    public List<NetworkEvent> sortByRiskDescending(List<NetworkEvent> events) {
        ArrayList<NetworkEvent> sorted = new ArrayList<>(events != null ? events : List.of());
        sorted.sort((a, b) -> Integer.compare(b.getRiskScore(), a.getRiskScore()));
        return sorted;
    }

    public double computeTotalMetric(List<NetworkEvent> events, RiskMetric metric) {
        if (events == null || metric == null) {
            return 0.0;
        }
        return events.stream()
                .mapToDouble(metric::compute)
                .sum();
    }

    @FunctionalInterface
    public interface EventFilter {
        boolean test(NetworkEvent event);
    }

    @FunctionalInterface
    public interface RiskMetric {
        double compute(NetworkEvent event);
    }

    public List<NetworkEvent> filterEvents(List<NetworkEvent> events, EventFilter filter) {
        ArrayList<NetworkEvent> result = new ArrayList<>();
        if (events == null || filter == null) {
            return result;
        }
        for (NetworkEvent event : events) {
            if (filter.test(event)) {
                result.add(event);
            }
        }
        return result;
    }

    /**
     * Sorts events from highest risk to lowest using a Comparator lambda
     * (course: JAVA- Lambda.pdf p.29).
     */
    public List<NetworkEvent> sortByRiskDescending(List<NetworkEvent> events) {
        ArrayList<NetworkEvent> sorted = new ArrayList<>(events != null ? events : List.of());
        sorted.sort((a, b) -> Integer.compare(b.getRiskScore(), a.getRiskScore()));
        return sorted;
    }

    public double computeTotalMetric(List<NetworkEvent> events, RiskMetric metric) {
        if (events == null || metric == null) {
            return 0.0;
        }
        return events.stream()
                .mapToDouble(metric::compute)
                .sum();
    }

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

    /**
     * Computes average risk score per event type using Collectors.groupingBy + averagingDouble
     * (course: JAVA- Streams_part2.pdf p.16).
     */
    public Map<EventType, Double> averageRiskByEventType(List<NetworkEvent> events) {
        if (events == null || events.isEmpty()) {
            return Map.of();
        }
        return events.stream()
                .collect(Collectors.groupingBy(
                        NetworkEvent::getEventType,
                        Collectors.averagingDouble(NetworkEvent::getRiskScore)
                ));
    }

    /**
     * Extracts unique source IP addresses using distinct() + sorted()
     * (course: JAVA- Streams_part1.pdf p.19-20).
     */
    public List<String> getDistinctSourceIps(List<NetworkEvent> events) {
        if (events == null || events.isEmpty()) {
            return List.of();
        }
        return events.stream()
                .map(NetworkEvent::getSourceIp)
                .distinct()
                .sorted()
                .collect(Collectors.toList());
    }

    /**
     * Paginates events sorted by descending risk score using skip() + limit()
     * (course: JAVA- Streams_part1.pdf p.21 & JAVA- Streams_part2.pdf p.2).
     */
    public List<NetworkEvent> paginateEvents(List<NetworkEvent> events, int pageIndex, int pageSize) {
        if (events == null || events.isEmpty() || pageIndex < 0 || pageSize <= 0) {
            return List.of();
        }
        long skipCount = (long) pageIndex * pageSize;
        return events.stream()
                .sorted(Comparator.comparingInt(NetworkEvent::getRiskScore).reversed())
                .skip(skipCount)
                .limit(pageSize)
                .collect(Collectors.toList());
    }

    /**
     * Traces intermediate pipeline stages using peek() without mutating source events
     * (course: JAVA- Streams_part2.pdf p.4-5).
     */
    public List<String> traceHighRiskPipeline(List<NetworkEvent> events, int minRisk, List<String> auditLog) {
        if (events == null || events.isEmpty()) {
            return List.of();
        }
        return events.stream()
                .filter(e -> e.getRiskScore() >= minRisk)
                .peek(e -> {
                    if (auditLog != null) {
                        auditLog.add("FILTERED:" + e.getSourceIp() + "(" + e.getRiskScore() + ")");
                    }
                })
                .map(e -> e.getSourceIp() + " -> " + e.getEventType().name())
                .peek(label -> {
                    if (auditLog != null) {
                        auditLog.add("MAPPED:" + label);
                    }
                })
                .collect(Collectors.toList());
    }

    /**
     * Applies an action to each suspicious event using forEach()
     * (course: JAVA- Streams_part1.pdf p.10).
     */
    public void forEachSuspiciousEvent(List<NetworkEvent> events, Consumer<NetworkEvent> action) {
        if (events == null || action == null) {
            return;
        }
        events.stream()
                .filter(NetworkEvent::isSuspicious)
                .forEach(action);
    }

    /**
     * Primitive IntStream summary stats: average(), min(), max() with orElse defaults
     * (course: JAVA- Streams_part1.pdf p.24-26, p.30).
     */
    public double getAverageRiskScore(List<NetworkEvent> events) {
        if (events == null || events.isEmpty()) {
            return 0.0;
        }
        return events.stream()
                .mapToInt(NetworkEvent::getRiskScore)
                .average()
                .orElse(0.0);
    }

    public int getMinRiskScore(List<NetworkEvent> events) {
        if (events == null || events.isEmpty()) {
            return 0;
        }
        return events.stream()
                .mapToInt(NetworkEvent::getRiskScore)
                .min()
                .orElse(0);
    }

    public int getMaxRiskScore(List<NetworkEvent> events) {
        if (events == null || events.isEmpty()) {
            return 0;
        }
        return events.stream()
                .mapToInt(NetworkEvent::getRiskScore)
                .max()
                .orElse(0);
    }

    /**
     * Finds highest-risk event using max(Comparator) and optionally triggers an action via ifPresent()
     * (course: JAVA- Streams_part2.pdf p.11).
     */
    public Optional<NetworkEvent> findHighestRiskEvent(List<NetworkEvent> events, Consumer<NetworkEvent> onFound) {
        if (events == null || events.isEmpty()) {
            return Optional.empty();
        }
        Optional<NetworkEvent> highest = events.stream()
                .max(Comparator.comparingInt(NetworkEvent::getRiskScore));
        if (onFound != null) {
            highest.ifPresent(onFound);
        }
        return highest;
    }

    /**
     * Short-circuiting search operations: findFirst() and findAny()
     * (course: JAVA- Streams_part2.pdf p.6, p.21).
     */
    public Optional<NetworkEvent> findFirstCriticalEvent(List<NetworkEvent> events, int criticalThreshold) {
        if (events == null || events.isEmpty()) {
            return Optional.empty();
        }
        return events.stream()
                .filter(e -> e.getRiskScore() >= criticalThreshold)
                .findFirst();
    }

    public Optional<NetworkEvent> findAnySuspiciousEvent(List<NetworkEvent> events) {
        if (events == null || events.isEmpty()) {
            return Optional.empty();
        }
        return events.parallelStream()
                .filter(NetworkEvent::isSuspicious)
                .findAny();
    }

    /**
     * Short-circuiting predicate checks: anyMatch(), allMatch(), noneMatch()
     * (course: JAVA- Streams_part2.pdf p.7-10).
     */
    public boolean hasAnyCriticalThreat(List<NetworkEvent> events, int criticalThreshold) {
        if (events == null || events.isEmpty()) {
            return false;
        }
        return events.stream().anyMatch(e -> e.getRiskScore() >= criticalThreshold);
    }

    public boolean allEventsWithinRiskLimit(List<NetworkEvent> events, int maxAllowedRisk) {
        if (events == null || events.isEmpty()) {
            return true;
        }
        return events.stream().allMatch(e -> e.getRiskScore() <= maxAllowedRisk);
    }

    public boolean hasNoSuspiciousEvents(List<NetworkEvent> events) {
        if (events == null || events.isEmpty()) {
            return true;
        }
        return events.stream().noneMatch(NetworkEvent::isSuspicious);
    }

    /**
     * Object reduction building a consolidated RiskSummary across all events
     * (course: JAVA- Streams_part2.pdf p.14).
     */
    public RiskSummary buildRiskSummary(List<NetworkEvent> events) {
        if (events == null || events.isEmpty()) {
            return new RiskSummary("EMPTY", 0, 0, 0L);
        }
        return events.stream()
                .map(e -> new RiskSummary(e.getSourceHost(), 1, e.getRiskScore(), e.getBytesTransferred()))
                .reduce(new RiskSummary("", 0, 0, 0L), RiskSummary::merge);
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
