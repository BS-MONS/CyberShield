package com.cybershield.service;

import com.cybershield.ai.DeviceBehavioralProfile;
import com.cybershield.ai.MachineLearningLabService;
import com.cybershield.ai.ModelEvaluationResult;
import com.cybershield.ai.SecurityAssistantService;
import com.cybershield.ai.SecurityIncident;
import com.cybershield.analytics.MapsBenchmarkService;
import com.cybershield.analytics.PerformanceLabService;
import com.cybershield.analytics.StreamAnalyticsService;
import com.cybershield.analytics.StressTestService;
import com.cybershield.concurrency.BoundedEventQueue;
import com.cybershield.concurrency.ErrorTracker;
import com.cybershield.concurrency.PerimeterGatekeeper;
import com.cybershield.concurrency.ThreadMonitorService;
import com.cybershield.concurrency.ThreadPoolManager;
import com.cybershield.config.AppDataManager;
import com.cybershield.config.SecurityConfig;
import com.cybershield.detection.IpActivityState;
import com.cybershield.detection.RiskScoringEngine;
import com.cybershield.engine.EventProcessingEngine;
import com.cybershield.model.BenchmarkResult;
import com.cybershield.model.BlockedIpEntry;
import com.cybershield.model.DashboardSnapshot;
import com.cybershield.model.EventType;
import com.cybershield.model.LabBenchmarkReport;
import com.cybershield.model.NetworkEvent;
import com.cybershield.model.SecurityAlert;
import com.cybershield.model.SimulationScenario;
import com.cybershield.model.SimulationState;
import com.cybershield.model.SystemHealthSnapshot;
import com.cybershield.model.SystemMetricsSnapshot;
import com.cybershield.model.ThreadMetrics;
import com.cybershield.model.ThreatSeverity;
import com.cybershield.model.TopologyEdge;
import com.cybershield.model.TopologyNode;
import com.cybershield.repository.AlertRepository;
import com.cybershield.repository.BlockedIpRepository;
import com.cybershield.repository.DatabaseManager;
import com.cybershield.repository.EventRepository;
import com.cybershield.simulation.NetworkSimulator;
import com.cybershield.simulation.VirtualHostTask;
import com.cybershield.util.CrashRecoveryManager;
import com.cybershield.util.CsvExporter;
import com.cybershield.util.InputValidator;
import com.cybershield.util.IpGenerator;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Future;

public class CyberShieldService {

    private static final int DEFAULT_QUEUE_CAPACITY = 15_000;

    private final AppDataManager appDataManager;
    private final SecurityConfig config;
    private final BoundedEventQueue eventQueue;
    private final PerimeterGatekeeper perimeterGatekeeper;
    private final ThreadPoolManager threadPoolManager;
    private final ThreadMonitorService threadMonitorService;
    private final DatabaseManager databaseManager;
    private final EventRepository eventRepository;
    private final AlertRepository alertRepository;
    private final BlockedIpRepository blockedIpRepository;
    private final EventProcessingEngine processingEngine;
    private final NetworkSimulator networkSimulator;
    private final StreamAnalyticsService analyticsService;
    private final PerformanceLabService performanceLabService;
    private final StressTestService stressTestService;
    private final MapsBenchmarkService mapsBenchmarkService;
    private final MachineLearningLabService mlLabService;
    private final SecurityAssistantService assistantService;

    public CyberShieldService() {
        this(null);
    }

    public CyberShieldService(String dbFilePath) {
        this.appDataManager = new AppDataManager();
        CrashRecoveryManager.installGlobalHandler(appDataManager);
        this.config = new SecurityConfig();
        appDataManager.applyPropertiesToConfig(appDataManager.loadPropertiesSafely(), config);
        String resolvedDbPath = dbFilePath != null ? dbFilePath : appDataManager.getDatabasePath().toString();
        this.eventQueue = new BoundedEventQueue(DEFAULT_QUEUE_CAPACITY);
        this.perimeterGatekeeper = new PerimeterGatekeeper(16);
        this.threadPoolManager = new ThreadPoolManager(config.getWorkerPoolSize());
        this.threadMonitorService = new ThreadMonitorService();
        this.databaseManager = new DatabaseManager(resolvedDbPath);
        this.eventRepository = new EventRepository(databaseManager);
        this.alertRepository = new AlertRepository(databaseManager);
        this.blockedIpRepository = new BlockedIpRepository(databaseManager);
        this.mlLabService = new MachineLearningLabService();
        this.assistantService = new SecurityAssistantService();
        this.processingEngine = new EventProcessingEngine(
                eventQueue,
                threadPoolManager,
                config,
                new RiskScoringEngine(),
                mlLabService,
                eventRepository,
                alertRepository,
                blockedIpRepository
        );
        this.networkSimulator = new NetworkSimulator(eventQueue, perimeterGatekeeper, config, processingEngine::isIpBlocked);
        this.analyticsService = new StreamAnalyticsService();
        this.performanceLabService = new PerformanceLabService();
        this.stressTestService = new StressTestService();
        this.mapsBenchmarkService = new MapsBenchmarkService();

        this.processingEngine.startConsumers();
        CompletableFuture.runAsync(() -> mlLabService.trainAndEvaluateAll(1_500, 500, config));
    }

    public void startSimulation() {
        networkSimulator.start();
    }

    public void pauseSimulation() {
        networkSimulator.pause();
    }

    public void resumeSimulation() {
        networkSimulator.resume();
    }

    public void stopSimulation() {
        networkSimulator.stop();
    }

    public SimulationState getSimulationState() {
        return networkSimulator.getState();
    }

    public int generateBurstEvents(int count) {
        return networkSimulator.generateBurst(count);
    }

    public void applySimulationConfig(int virtualHosts, int speedMs, double suspiciousRatio) {
        config.setVirtualHostCount(virtualHosts);
        config.setSimulationSpeedMs(speedMs);
        config.setSuspiciousTrafficRatio(suspiciousRatio);
        networkSimulator.restartIfRunning();
    }

    public void applyWorkerPoolSize(int poolSize) {
        config.setWorkerPoolSize(poolSize);
        threadPoolManager.resizeWorkerPool(poolSize);
        processingEngine.stopConsumers();
        processingEngine.startConsumers();
    }

    public DashboardSnapshot captureDashboardSnapshot() {
        List<SecurityAlert> alerts = processingEngine.getAlertsSnapshot();
        List<NetworkEvent> events = processingEngine.getAllBufferedEventsSnapshot();
        Map<ThreatSeverity, Long> threatDist = analyticsService.groupAlertsBySeverity(alerts);
        Map<EventType, Long> eventDist = analyticsService.groupEventsByType(events);

        return new DashboardSnapshot(
                processingEngine.getTotalProcessedEvents(),
                processingEngine.getTotalSuspiciousEvents(),
                alerts.size(),
                processingEngine.getBlockedIpsSnapshot().size(),
                threadMonitorService.countActiveCyberShieldThreads(),
                eventQueue.size(),
                eventQueue.getCapacity(),
                threadPoolManager.getCompletedTasks(),
                processingEngine.getEventsPerSecond(),
                networkSimulator.getState(),
                threatDist,
                eventDist
        );
    }

    public List<NetworkEvent> getRecentEvents(int limit) {
        return processingEngine.getRecentEvents(limit);
    }

    public List<NetworkEvent> getAllBufferedEvents() {
        return processingEngine.getAllBufferedEventsSnapshot();
    }

    public List<SecurityAlert> getAlerts() {
        return processingEngine.getAlertsSnapshot();
    }

    public List<BlockedIpEntry> getBlockedIps() {
        return processingEngine.getBlockedIpsSnapshot();
    }

    public void blockIp(String ip, String reason, int riskScore) {
        if (!InputValidator.isValidIpv4(ip)) {
            throw new IllegalArgumentException("Invalid IPv4 address: " + InputValidator.sanitizeText(ip, 32));
        }
        processingEngine.blockIp(ip.trim(), InputValidator.sanitizeText(reason, 120), riskScore, false);
    }

    public void unblockIp(String ip) {
        processingEngine.unblockIp(ip);
    }

    public boolean isIpBlocked(String ip) {
        return processingEngine.isIpBlocked(ip);
    }

    public List<ThreadMetrics> getThreadMetrics() {
        return threadMonitorService.captureThreadSnapshot();
    }

    public LinkedHashMap<String, Double> getTopSuspiciousIps(int limit) {
        return analyticsService.rankTopSuspiciousIps(processingEngine.getAllBufferedEventsSnapshot(), limit);
    }

    public LinkedHashMap<String, Long> getTopPayloadTags(int limit) {
        return analyticsService.topPayloadTags(processingEngine.getAllBufferedEventsSnapshot(), limit);
    }

    public Map<EventType, Long> getEventsByCategory() {
        return analyticsService.groupEventsByType(processingEngine.getAllBufferedEventsSnapshot());
    }

    public Map<Boolean, List<NetworkEvent>> getPartitionedEvents() {
        return analyticsService.partitionSuspiciousEvents(processingEngine.getAllBufferedEventsSnapshot());
    }

    public long getSuspiciousBytesTransferred() {
        return analyticsService.calculateSuspiciousBytesTransferred(processingEngine.getAllBufferedEventsSnapshot());
    }

public CompletableFuture<BenchmarkResult> runStreamBenchmarkAsync(int minEvents) {
        return CompletableFuture.supplyAsync(() -> {
            List<NetworkEvent> dataset = new ArrayList<>(processingEngine.getAllBufferedEventsSnapshot());
            if (dataset.size() < minEvents) {
                int toGenerate = minEvents - dataset.size();
                int hosts = Math.max(1, config.getVirtualHostCount());
                for (int i = 0; i < toGenerate; i++) {
                    int hostIdx = i % hosts;
                    NetworkEvent synthetic = VirtualHostTask.generateEvent(
                            hostIdx,
                            "BENCH-" + hostIdx,
                            IpGenerator.randomInternalHostIp(hostIdx),
                            config
                    );
                    synthetic.setRiskScore((i % 5 == 0) ? 75 : 15);
                    synthetic.setSuspicious(i % 5 == 0);
                    dataset.add(synthetic);
                }
            }
            Callable<BenchmarkResult> benchmarkCallable = () -> analyticsService.runStreamBenchmark(dataset);
            Future<BenchmarkResult> future = threadPoolManager.submitCallable(benchmarkCallable);
            try {
                return future.get();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new RuntimeException("Benchmark interrupted", e);
            } catch (java.util.concurrent.ExecutionException e) {
                throw new RuntimeException("Benchmark execution failed", e.getCause());
            }
        }).exceptionally(ex -> {
            throw new RuntimeException("Benchmark execution failed", ex);
        });
    }

    public void exportCsvReport(Path eventsFile, Path alertsFile) throws IOException {
        List<NetworkEvent> events = processingEngine.getAllBufferedEventsSnapshot();
        List<SecurityAlert> alerts = processingEngine.getAlertsSnapshot();
        LinkedHashMap<String, Double> topIps = analyticsService.rankTopSuspiciousIps(events, 10);
        if (eventsFile != null) {
            CsvExporter.exportEvents(eventsFile, events);
        }
        if (alertsFile != null) {
            CsvExporter.exportAlertsReport(alertsFile, alerts, topIps);
        }
    }

    public long getPersistedEventCount() {
        return eventRepository.count();
    }

    public void clearDatabaseAndReset() {
        boolean wasRunning = networkSimulator.getState() == SimulationState.RUNNING;
        networkSimulator.stop();
        processingEngine.clearInMemoryState();
        databaseManager.clearAllData();
        if (wasRunning) {
            networkSimulator.start();
        }
    }

    public SecurityConfig getConfig() {
        return config;
    }

    public AppDataManager getAppDataManager() {
        return appDataManager;
    }

    public EventProcessingEngine getProcessingEngine() {
        return processingEngine;
    }

    public StreamAnalyticsService getAnalyticsService() {
        return analyticsService;
    }

    public BoundedEventQueue getEventQueue() {
        return eventQueue;
    }

    public PerimeterGatekeeper getPerimeterGatekeeper() {
        return perimeterGatekeeper;
    }

    public void setSimulationScenario(SimulationScenario scenario) {
        config.setSimulationScenario(scenario);
    }

    public SimulationScenario getSimulationScenario() {
        return config.getSimulationScenario();
    }

    public SystemMetricsSnapshot captureSystemMetrics() {
        return threadMonitorService.captureSystemMetrics(
                processingEngine.getAverageLatencyMicros(),
                processingEngine.getMaxLatencyMicros()
        );
    }

    public CompletableFuture<LabBenchmarkReport> runPerformanceLabAsync(int eventCount) {
        return CompletableFuture.supplyAsync(() -> performanceLabService.runFullComparison(eventCount, config));
    }

    public MachineLearningLabService getMlLabService() {
        return mlLabService;
    }

    public CompletableFuture<List<ModelEvaluationResult>> trainAndEvaluateMlAsync(int trainSize, int testSize) {
        return CompletableFuture.supplyAsync(() -> mlLabService.trainAndEvaluateAll(trainSize, testSize, config));
    }

    public List<DeviceBehavioralProfile> getDeviceProfiles() {
        return processingEngine.getDeviceProfilesSnapshot();
    }

    public List<SecurityIncident> getPrioritizedIncidents() {
        return processingEngine.getPrioritizedIncidents();
    }

    public int getDeduplicatedAlertCount() {
        return processingEngine.getDeduplicatedAlertCount();
    }

    public List<String> getAutomatedResponseLog() {
        return processingEngine.getAutomatedResponseLog();
    }

    public String askAssistant(String question) {
        return assistantService.answerQuestion(question, this);
    }

    public NotificationService getNotificationService() {
        return processingEngine.getNotificationService();
    }

    public ErrorTracker getErrorTracker() {
        return processingEngine.getErrorTracker();
    }

    public SystemHealthSnapshot captureSystemHealth() {
        return threadMonitorService.captureSystemHealth(
                processingEngine.getAverageLatencyMicros(),
                databaseManager.isHealthy(),
                databaseManager.getDatabaseSizeKb(),
                eventQueue.size(),
                eventQueue.getCapacity(),
                eventQueue.getDroppedCount(),
                processingEngine.getErrorTracker().getTotalErrors()
        );
    }

    public StressTestService getStressTestService() {
        return stressTestService;
    }

    public MapsBenchmarkService getMapsBenchmarkService() {
        return mapsBenchmarkService;
    }

    public void backupDatabase(Path target) throws IOException {
        databaseManager.backupDatabase(InputValidator.validateSafeExportPath(target));
    }

    public void restoreDatabase(Path source) throws IOException {
        databaseManager.restoreDatabase(source.toAbsolutePath().normalize());
    }

    public int applyRetentionPolicy(int maxHours, int maxRows) {
        int a = databaseManager.purgeEventsOlderThanHours(maxHours);
        int b = databaseManager.enforceMaxEventRows(maxRows);
        return a + b;
    }

    public List<TopologyNode> getTopologyNodes() {
        List<TopologyNode> nodes = new ArrayList<>();
        
        List<String> servers = List.of("10.0.10.10", "10.0.10.20", "10.0.10.30", "10.0.10.40", "10.0.10.50");
        List<String> serverNames = List.of("Auth-Srv", "Core-DB", "API-GW", "Vault-Srv", "Bastion");
        for (int i = 0; i < servers.size(); i++) {
            String ip = servers.get(i);
            IpActivityState st = processingEngine.getIpActivityMap().get(ip);
            nodes.add(new TopologyNode(
                    ip,
                    serverNames.get(i),
                    ip,
                    TopologyNode.NodeType.SERVER,
                    st != null ? st.getTotalEvents() : 0,
                    st != null ? st.getMaxRiskScore() : 0,
                    processingEngine.isIpBlocked(ip),
                    st != null ? st.getLastSeen() : java.time.Instant.now()
            ));
        }

for (Map.Entry<String, IpActivityState> entry : processingEngine.getIpActivityMap().entrySet()) {
            String ip = entry.getKey();
            if (servers.contains(ip)) {
                continue;
            }
            IpActivityState st = entry.getValue();
            boolean isThreat = ip.startsWith("172.16.");
            nodes.add(new TopologyNode(
                    ip,
                    isThreat ? "Threat-" + ip.substring(ip.lastIndexOf('.') + 1) : "Host-" + ip.substring(ip.lastIndexOf('.') + 1),
                    ip,
                    isThreat ? TopologyNode.NodeType.THREAT_SOURCE : TopologyNode.NodeType.WORKSTATION,
                    st.getTotalEvents(),
                    st.getMaxRiskScore(),
                    processingEngine.isIpBlocked(ip),
                    st.getLastSeen()
            ));
        }
        return nodes;
    }

    public List<TopologyEdge> getRecentTopologyEdges(int limit) {
        return processingEngine.getRecentEvents(limit).stream()
                .map(e -> new TopologyEdge(
                        e.getSourceIp(),
                        e.getDestinationIp(),
                        e.getEventType(),
                        e.getRiskScore(),
                        e.isSuspicious(),
                        e.getBytesTransferred()
                ))
                .toList();
    }

public List<String> runConcurrentAuditChecks() {
        List<Callable<String>> checks = List.of(
                () -> Thread.currentThread().getName() + " -> Queue Health: " + eventQueue.size() + "/" + eventQueue.getCapacity(),
                () -> Thread.currentThread().getName() + " -> Semaphore Permits: " + perimeterGatekeeper.getAvailablePermits() + "/" + perimeterGatekeeper.getMaxPermits()
                        + " (Attempts: " + perimeterGatekeeper.getTotalAttempts() + ")",
                () -> Thread.currentThread().getName() + " -> Blocked IPs: " + processingEngine.getBlockedIpsSnapshot().size()
                        + " | Total Alerts: " + processingEngine.getAlertsSnapshot().size()
        );
        List<String> results = new ArrayList<>();
        try {
            List<Future<String>> futures = threadPoolManager.invokeAllCallables(checks);
            for (Future<String> future : futures) {
                results.add(future.get());
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            results.add("Audit interrupted");
        } catch (java.util.concurrent.ExecutionException e) {
            results.add("Audit failed: " + e.getMessage());
        }
        return results;
    }

    public void shutdown() {
        networkSimulator.stop();
        processingEngine.stopConsumers();
        threadPoolManager.shutdown();
    }
}
