package com.cybershield.engine;

import com.cybershield.ai.AutomatedResponseEngine;
import com.cybershield.ai.DeviceBehavioralProfile;
import com.cybershield.ai.IncidentCorrelationEngine;
import com.cybershield.ai.MachineLearningLabService;
import com.cybershield.ai.SecurityIncident;
import com.cybershield.concurrency.BoundedEventQueue;
import com.cybershield.concurrency.ErrorTracker;
import com.cybershield.concurrency.ThreadPoolManager;
import com.cybershield.config.SecurityConfig;
import com.cybershield.detection.HybridDetectionEngine;
import com.cybershield.detection.HybridDetectionResult;
import com.cybershield.detection.IpActivityState;
import com.cybershield.detection.RiskScoringEngine;
import com.cybershield.model.BlockedIpEntry;
import com.cybershield.model.EventType;
import com.cybershield.model.NetworkEvent;
import com.cybershield.model.SecurityAlert;
import com.cybershield.repository.AlertRepository;
import com.cybershield.repository.BlockedIpRepository;
import com.cybershield.repository.EventRepository;
import com.cybershield.service.NotificationService;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;

public class EventProcessingEngine {

    private static final int MAX_IN_MEMORY_EVENTS = 25_000;

    private final BoundedEventQueue eventQueue;
    private final ThreadPoolManager threadPoolManager;
    private final SecurityConfig config;
    private final RiskScoringEngine riskScoringEngine;
    private final HybridDetectionEngine hybridEngine;
    private final IncidentCorrelationEngine incidentCorrelationEngine;
    private final AutomatedResponseEngine automatedResponseEngine;
    private final NotificationService notificationService;
    private final ErrorTracker errorTracker = new ErrorTracker();
    private final EventRepository eventRepository;
    private final AlertRepository alertRepository;
    private final BlockedIpRepository blockedIpRepository;

    private final ConcurrentHashMap<String, IpActivityState> ipActivityMap = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, DeviceBehavioralProfile> deviceProfiles = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, Long> eventCountByIp = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<EventType, Integer> eventTypeCounts = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, BlockedIpEntry> blockedIps = new ConcurrentHashMap<>();

    private final TreeMap<Instant, List<NetworkEvent>> chronologicalHistory = new TreeMap<>();
    private final ReentrantLock historyLock = new ReentrantLock(true);
    private final List<NetworkEvent> recentEventsBuffer = new ArrayList<>(MAX_IN_MEMORY_EVENTS);

    private final List<SecurityAlert> alertHistory = new ArrayList<>();
    private final Object alertLock = new Object();
    private final ReentrantLock alertSignalLock = new ReentrantLock(true);
    private final Condition newAlertCondition = alertSignalLock.newCondition();

    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicLong totalProcessedEvents = new AtomicLong(0);
    private final AtomicLong totalSuspiciousEvents = new AtomicLong(0);
    private volatile double eventsPerSecond = 0.0;
    private long lastProcessedSnapshot = 0L;
    private long lastRateCheckTimeNanos = System.nanoTime();
    private final AtomicLong totalLatencyNanos = new AtomicLong(0);
    private final AtomicLong maxLatencyNanos = new AtomicLong(0);

    public EventProcessingEngine(
            BoundedEventQueue eventQueue,
            ThreadPoolManager threadPoolManager,
            SecurityConfig config,
            RiskScoringEngine riskScoringEngine,
            EventRepository eventRepository,
            AlertRepository alertRepository,
            BlockedIpRepository blockedIpRepository) {
        this(eventQueue, threadPoolManager, config, riskScoringEngine, new MachineLearningLabService(),
                eventRepository, alertRepository, blockedIpRepository);
    }

    public EventProcessingEngine(
            BoundedEventQueue eventQueue,
            ThreadPoolManager threadPoolManager,
            SecurityConfig config,
            RiskScoringEngine riskScoringEngine,
            MachineLearningLabService mlLabService,
            EventRepository eventRepository,
            AlertRepository alertRepository,
            BlockedIpRepository blockedIpRepository) {
        this.eventQueue = eventQueue;
        this.threadPoolManager = threadPoolManager;
        this.config = config;
        this.riskScoringEngine = riskScoringEngine;
        this.automatedResponseEngine = new AutomatedResponseEngine();
        this.incidentCorrelationEngine = new IncidentCorrelationEngine();
        this.notificationService = new NotificationService();
        this.hybridEngine = new HybridDetectionEngine(riskScoringEngine, mlLabService, automatedResponseEngine);
        this.eventRepository = eventRepository;
        this.alertRepository = alertRepository;
        this.blockedIpRepository = blockedIpRepository;

        loadPersistedState();
    }

    private void loadPersistedState() {
        for (BlockedIpEntry entry : blockedIpRepository.findAll()) {
            blockedIps.put(entry.getIpAddress(), entry);
        }
        synchronized (alertLock) {
            alertHistory.addAll(alertRepository.findAll());
        }
    }

    public synchronized void startConsumers() {
        if (running.get()) {
            return;
        }
        running.set(true);
        int workers = config.getWorkerPoolSize();
        for (int i = 0; i < workers; i++) {
            threadPoolManager.submitWorker(this::consumeLoop);
        }

        threadPoolManager.scheduleAtFixedRate(this::updateProcessingRate, 1000, 1000);
        threadPoolManager.scheduleAtFixedRate(() -> {
            expireBlockedIps();
            automatedResponseEngine.restoreExpiredDevices(deviceProfiles);
        }, 5000, 5000);
    }

    public void stopConsumers() {
        running.set(false);
    }

    private void consumeLoop() {
        while (running.get() && !Thread.currentThread().isInterrupted()) {
            try {
                NetworkEvent event = eventQueue.poll(100, TimeUnit.MILLISECONDS);
                if (event != null) {
                    processSingleEvent(event);
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            } catch (Throwable ex) {
                errorTracker.recordWorkerRecovery(Thread.currentThread().getName(), ex);
            }
        }
    }

    public void processSingleEvent(NetworkEvent event) {
        long startNanos = System.nanoTime();

        IpActivityState ipState = updateActivityMaps(event);
        DeviceBehavioralProfile profile = deviceProfiles.computeIfAbsent(
                event.getSourceIp(), ip -> new DeviceBehavioralProfile(ip, event.getSourceHost()));

        HybridDetectionResult detection = hybridEngine.evaluate(event, ipState, profile, config);
        profile.update(event);

        recordInHistoryTreeMap(event);

        totalProcessedEvents.incrementAndGet();
        eventQueue.markProcessed();
        if (event.isSuspicious()) {
            totalSuspiciousEvents.incrementAndGet();
        }

        if (detection.triggered()) {
            handleThreatAlert(event, ipState, profile, detection);
        }

        if (event.isSuspicious() || eventQueue.size() < 500) {
            threadPoolManager.runAsyncIo(() -> eventRepository.save(event));
        }

        long elapsedNanos = Math.max(0L, System.nanoTime() - startNanos);
        totalLatencyNanos.addAndGet(elapsedNanos);
        maxLatencyNanos.accumulateAndGet(elapsedNanos, Math::max);
    }

    private IpActivityState updateActivityMaps(NetworkEvent event) {
        IpActivityState ipState = ipActivityMap.computeIfAbsent(event.getSourceIp(), IpActivityState::new);
        ipState.recordEvent(event, config.getTimeWindowSeconds());
        eventCountByIp.merge(event.getSourceIp(), 1L, Long::sum);
        eventTypeCounts.compute(event.getEventType(), (k, v) -> (v == null) ? 1 : v + 1);
        return ipState;
    }

    private void recordInHistoryTreeMap(NetworkEvent event) {
        historyLock.lock();
        try {
            chronologicalHistory.computeIfAbsent(event.getTimestamp(), k -> new ArrayList<>()).add(event);
            recentEventsBuffer.add(event);
            if (recentEventsBuffer.size() > MAX_IN_MEMORY_EVENTS) {
                NetworkEvent oldest = recentEventsBuffer.remove(0);
                List<NetworkEvent> atTime = chronologicalHistory.get(oldest.getTimestamp());
                if (atTime != null) {
                    atTime.remove(oldest);
                    if (atTime.isEmpty()) {
                        chronologicalHistory.remove(oldest.getTimestamp());
                    }
                }
            }
        } finally {
            historyLock.unlock();
        }
    }

    private void handleThreatAlert(
            NetworkEvent event,
            IpActivityState ipState,
            DeviceBehavioralProfile profile,
            HybridDetectionResult detection) {
        boolean autoBlocked = detection.unifiedRiskScore() >= config.getAutoBlockRiskThreshold();
        SecurityAlert alert = SecurityAlert.create(
                event.getSourceIp(),
                detection.threatType(),
                detection.unifiedRiskScore(),
                "[" + detection.detectionMethod() + " | Conf: " + String.format("%.0f%%", detection.confidencePercent()) + "] "
                        + detection.supportingEvidence(),
                ipState.getTotalEvents(),
                autoBlocked || isIpBlocked(event.getSourceIp())
        );

        automatedResponseEngine.executeAutomatedResponse(
                event.getSourceIp(),
                alert.getSeverity(),
                detection.threatType(),
                profile,
                () -> blockIp(event.getSourceIp(), detection.threatType() + " (AI Auto-Containment)", detection.unifiedRiskScore(), true)
        );
        incidentCorrelationEngine.correlate(alert, detection.recommendedResponse());
        notificationService.publishFromAlert(alert);

        synchronized (alertLock) {
            alertHistory.add(0, alert);
            if (alertHistory.size() > 5_000) {
                alertHistory.remove(alertHistory.size() - 1);
            }
        }

        if (alertSignalLock.tryLock()) {
            try {
                newAlertCondition.signalAll();
            } finally {
                alertSignalLock.unlock();
            }
        }

        threadPoolManager.runAsyncIo(() -> alertRepository.save(alert));
    }

    private void updateProcessingRate() {
        long now = System.nanoTime();
        long currentProcessed = totalProcessedEvents.get();
        double elapsedSec = (now - lastRateCheckTimeNanos) / 1_000_000_000.0;
        if (elapsedSec > 0) {
            eventsPerSecond = (currentProcessed - lastProcessedSnapshot) / elapsedSec;
        }
        lastProcessedSnapshot = currentProcessed;
        lastRateCheckTimeNanos = now;
    }

    public void blockIp(String ipAddress, String reason, int riskScore, boolean autoBlocked) {
        Instant now = Instant.now();
        int expSec = autoBlocked ? config.getAutoBlockExpirationSeconds() : 0;
        Instant expiresAt = expSec > 0 ? now.plusSeconds(expSec) : null;
        BlockedIpEntry entry = new BlockedIpEntry(ipAddress, reason, now, expiresAt, riskScore, autoBlocked);
        blockedIps.put(ipAddress, entry);
        synchronized (alertLock) {
            for (SecurityAlert alert : alertHistory) {
                if (alert.getSourceIp().equals(ipAddress)) {
                    alert.setBlocked(true);
                }
            }
        }
        threadPoolManager.runAsyncIo(() -> {
            blockedIpRepository.save(entry);
            alertRepository.updateBlockedByIp(ipAddress, true);
        });
    }

    public int expireBlockedIps() {
        Instant now = Instant.now();
        List<String> expired = blockedIps.values().stream()
                .filter(e -> e.isExpired(now))
                .map(BlockedIpEntry::getIpAddress)
                .toList();
        for (String ip : expired) {
            unblockIp(ip);
        }
        return expired.size();
    }

    public void unblockIp(String ipAddress) {
        blockedIps.remove(ipAddress);
        synchronized (alertLock) {
            for (SecurityAlert alert : alertHistory) {
                if (alert.getSourceIp().equals(ipAddress)) {
                    alert.setBlocked(false);
                }
            }
        }
        threadPoolManager.runAsyncIo(() -> {
            blockedIpRepository.deleteByIp(ipAddress);
            alertRepository.updateBlockedByIp(ipAddress, false);
        });
    }

    public boolean isIpBlocked(String ipAddress) {
        BlockedIpEntry entry = blockedIps.get(ipAddress);
        if (entry == null) {
            return false;
        }
        if (entry.isExpired(Instant.now())) {
            unblockIp(ipAddress);
            return false;
        }
        return true;
    }

    public double getAverageLatencyMicros() {
        long count = totalProcessedEvents.get();
        return count > 0 ? (totalLatencyNanos.get() / (double) count) / 1_000.0 : 0.0;
    }

    public double getMaxLatencyMicros() {
        return maxLatencyNanos.get() / 1_000.0;
    }

    public List<NetworkEvent> getAllBufferedEventsSnapshot() {
        historyLock.lock();
        try {
            return new ArrayList<>(recentEventsBuffer);
        } finally {
            historyLock.unlock();
        }
    }

    public List<NetworkEvent> getRecentEvents(int limit) {
        historyLock.lock();
        try {
            int size = recentEventsBuffer.size();
            int from = Math.max(0, size - limit);
            List<NetworkEvent> slice = new ArrayList<>(recentEventsBuffer.subList(from, size));
            Collections.reverse(slice);
            return slice;
        } finally {
            historyLock.unlock();
        }
    }

    public TreeMap<Instant, List<NetworkEvent>> getChronologicalHistorySnapshot() {
        historyLock.lock();
        try {
            return new TreeMap<>(chronologicalHistory);
        } finally {
            historyLock.unlock();
        }
    }

    public List<SecurityAlert> getAlertsSnapshot() {
        synchronized (alertLock) {
            return new ArrayList<>(alertHistory);
        }
    }

    public List<BlockedIpEntry> getBlockedIpsSnapshot() {
        return new ArrayList<>(blockedIps.values());
    }

    public Map<String, IpActivityState> getIpActivityMap() {
        return Collections.unmodifiableMap(ipActivityMap);
    }

    public List<DeviceBehavioralProfile> getDeviceProfilesSnapshot() {
        return new ArrayList<>(deviceProfiles.values());
    }

    public List<SecurityIncident> getPrioritizedIncidents() {
        return incidentCorrelationEngine.getPrioritizedIncidents();
    }

    public int getDeduplicatedAlertCount() {
        return incidentCorrelationEngine.getDeduplicatedAlertCount();
    }

    public List<String> getAutomatedResponseLog() {
        return automatedResponseEngine.getResponseLogSnapshot();
    }

    public NotificationService getNotificationService() {
        return notificationService;
    }

    public ErrorTracker getErrorTracker() {
        return errorTracker;
    }

    public Map<String, Long> getEventCountByIp() {
        return Collections.unmodifiableMap(eventCountByIp);
    }

    public Map<EventType, Integer> getEventTypeCounts() {
        return Collections.unmodifiableMap(eventTypeCounts);
    }

    public long getTotalProcessedEvents() {
        return totalProcessedEvents.get();
    }

    public long getTotalSuspiciousEvents() {
        return totalSuspiciousEvents.get();
    }

    public double getEventsPerSecond() {
        return eventsPerSecond;
    }

    public void clearInMemoryState() {
        historyLock.lock();
        try {
            chronologicalHistory.clear();
            recentEventsBuffer.clear();
        } finally {
            historyLock.unlock();
        }
        synchronized (alertLock) {
            alertHistory.clear();
        }
        ipActivityMap.clear();
        deviceProfiles.clear();
        incidentCorrelationEngine.clear();
        automatedResponseEngine.clear();
        eventCountByIp.clear();
        eventTypeCounts.clear();
        blockedIps.clear();
        totalProcessedEvents.set(0);
        totalSuspiciousEvents.set(0);
        eventQueue.clear();
        eventQueue.resetCounters();
    }
}
