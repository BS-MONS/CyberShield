package com.cybershield.detection;

import com.cybershield.model.EventType;
import com.cybershield.model.NetworkEvent;

import java.time.Instant;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.LinkedList;
import java.util.Queue;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

public class IpActivityState {

    private final String ipAddress;
    private final AtomicInteger totalEvents = new AtomicInteger(0);
    private final AtomicInteger failedAuthCount = new AtomicInteger(0);
    private final AtomicLong totalBytes = new AtomicLong(0);
    private final AtomicInteger maxRiskScore = new AtomicInteger(0);

    private final Queue<Instant> recentFailedAuths = new LinkedList<>();
    private final Queue<NetworkEvent> windowEvents = new LinkedList<>();
    private final Set<Integer> accessedPorts = new HashSet<>();
    private volatile Instant lastSeen = Instant.now();

    public IpActivityState(String ipAddress) {
        this.ipAddress = ipAddress;
    }

    public synchronized void recordEvent(NetworkEvent event) {
        recordEvent(event, 30);
    }

    public synchronized void recordEvent(NetworkEvent event, int windowSeconds) {
        totalEvents.incrementAndGet();
        totalBytes.addAndGet(event.getBytesTransferred());
        lastSeen = event.getTimestamp();
        accessedPorts.add(event.getPort());

        Instant cutoff = event.getTimestamp().minusSeconds(Math.max(5, windowSeconds));
        while (!recentFailedAuths.isEmpty() && recentFailedAuths.peek().isBefore(cutoff)) {
            recentFailedAuths.poll();
        }
        while (!windowEvents.isEmpty() && windowEvents.peek().getTimestamp().isBefore(cutoff)) {
            windowEvents.poll();
        }

        windowEvents.add(event);
        if (event.getEventType() == EventType.AUTH_FAILURE) {
            failedAuthCount.incrementAndGet();
            recentFailedAuths.add(event.getTimestamp());
        }
    }

    public synchronized int getRecentFailedAuthCount() {
        return recentFailedAuths.size();
    }

    public synchronized int getDistinctPortCount() {
        return accessedPorts.size();
    }

    public synchronized int getWindowEventCount() {
        return windowEvents.size();
    }

    public synchronized int getWindowSuspiciousEventCount() {
        int count = 0;
        for (NetworkEvent ev : windowEvents) {
            if (ev.isSuspicious() || ev.getEventType().isInherentlySuspicious()) {
                count++;
            }
        }
        return count;
    }

    public synchronized Set<EventType> getWindowSuspiciousVectors() {
        EnumSet<EventType> vectors = EnumSet.noneOf(EventType.class);
        for (NetworkEvent ev : windowEvents) {
            if (ev.isSuspicious() || ev.getEventType().isInherentlySuspicious()) {
                vectors.add(ev.getEventType());
            }
        }
        return vectors;
    }

    public synchronized long getWindowBytesTransferred() {
        long sum = 0L;
        for (NetworkEvent ev : windowEvents) {
            sum += ev.getBytesTransferred();
        }
        return sum;
    }

    public void updateMaxRisk(int score) {
        maxRiskScore.accumulateAndGet(score, Math::max);
    }

    public String getIpAddress() {
        return ipAddress;
    }

    public int getTotalEvents() {
        return totalEvents.get();
    }

    public int getFailedAuthCount() {
        return failedAuthCount.get();
    }

    public long getTotalBytes() {
        return totalBytes.get();
    }

    public int getMaxRiskScore() {
        return maxRiskScore.get();
    }

    public Instant getLastSeen() {
        return lastSeen;
    }

    public synchronized void resetWindowCounters() {
        recentFailedAuths.clear();
        windowEvents.clear();
        accessedPorts.clear();
    }
}
