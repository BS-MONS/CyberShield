package com.cybershield.ai;

import com.cybershield.model.EventType;
import com.cybershield.model.NetworkEvent;

import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

public class DeviceBehavioralProfile {

    private final String ipAddress;
    private volatile String hostName;
    private final AtomicInteger totalConnections = new AtomicInteger(0);
    private final AtomicInteger authSuccessCount = new AtomicInteger(0);
    private final AtomicInteger authFailureCount = new AtomicInteger(0);

    private double meanBytes = 0.0;
    private double m2Bytes = 0.0;
    private final ConcurrentHashMap<Integer, Integer> activityHours = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<Integer, Integer> accessedPorts = new ConcurrentHashMap<>();
    private final List<Integer> riskHistory = new ArrayList<>();

    private volatile double lastBehavioralDeviation = 0.0;
    private volatile Instant isolatedUntil = null;
    private volatile boolean highSensitivity = false;
    private volatile Instant lastSeen = Instant.now();

    public DeviceBehavioralProfile(String ipAddress, String hostName) {
        this.ipAddress = ipAddress;
        this.hostName = hostName != null ? hostName : ipAddress;
    }

    public synchronized void update(NetworkEvent event) {
        if (event.getSourceHost() != null && !event.getSourceHost().isBlank()) {
            this.hostName = event.getSourceHost();
        }
        this.lastSeen = event.getTimestamp();
        int n = totalConnections.incrementAndGet();

        if (event.getEventType() == EventType.AUTH_SUCCESS) {
            authSuccessCount.incrementAndGet();
        } else if (event.getEventType() == EventType.AUTH_FAILURE) {
            authFailureCount.incrementAndGet();
        }

double x = event.getBytesTransferred();
        double delta = x - meanBytes;
        meanBytes += delta / n;
        double delta2 = x - meanBytes;
        m2Bytes += delta * delta2;

        int hour = event.getTimestamp().atZone(ZoneOffset.UTC).getHour();
        activityHours.merge(hour, 1, Integer::sum);
        accessedPorts.merge(event.getPort(), 1, Integer::sum);

        this.lastBehavioralDeviation = computeVolumeDeviation(event.getBytesTransferred());
        riskHistory.add(event.getRiskScore());
        if (riskHistory.size() > 500) {
            riskHistory.remove(0);
        }
    }

    public synchronized double computeVolumeDeviation(long bytes) {
        int n = totalConnections.get();
        if (n < 3) {
            return 0.0;
        }
        double variance = m2Bytes / Math.max(1, n - 1);
        double stdDev = Math.max(512.0, Math.sqrt(variance));
        return Math.abs(bytes - meanBytes) / stdDev;
    }

    public synchronized double getAverageHistoricalRisk() {
        return riskHistory.stream()
                .mapToInt(Integer::intValue)
                .average()
                .orElse(0.0);
    }

    public synchronized int getPeakRiskScore() {
        return riskHistory.stream()
                .mapToInt(Integer::intValue)
                .max()
                .orElse(0);
    }

    public List<Integer> getTopAccessedPorts(int limit) {
        return accessedPorts.entrySet().stream()
                .sorted(Map.Entry.<Integer, Integer>comparingByValue(Comparator.reverseOrder()))
                .limit(limit)
                .map(Map.Entry::getKey)
                .toList();
    }

    public void isolateForSeconds(int seconds) {
        this.isolatedUntil = Instant.now().plusSeconds(Math.max(5, seconds));
    }

    public void restore() {
        this.isolatedUntil = null;
        this.highSensitivity = false;
    }

    public boolean isIsolated() {
        Instant until = isolatedUntil;
        if (until == null) {
            return false;
        }
        if (Instant.now().isAfter(until)) {
            isolatedUntil = null;
            return false;
        }
        return true;
    }

    public String getIpAddress() { return ipAddress; }
    public String getHostName() { return hostName; }
    public int getTotalConnections() { return totalConnections.get(); }
    public int getAuthSuccessCount() { return authSuccessCount.get(); }
    public int getAuthFailureCount() { return authFailureCount.get(); }
    public synchronized double getMeanBytes() { return meanBytes; }
    public double getLastBehavioralDeviation() { return lastBehavioralDeviation; }
    public boolean isHighSensitivity() { return highSensitivity; }
    public void setHighSensitivity(boolean highSensitivity) { this.highSensitivity = highSensitivity; }
    public Instant getIsolatedUntil() { return isolatedUntil; }
    public Instant getLastSeen() { return lastSeen; }
}
