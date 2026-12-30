package com.cybershield.controller;

import com.cybershield.config.SecurityConfig;
import com.cybershield.model.BlockedIpEntry;
import com.cybershield.model.DashboardSnapshot;
import com.cybershield.model.EventType;
import com.cybershield.model.NetworkEvent;
import com.cybershield.model.SecurityAlert;
import com.cybershield.model.ThreadMetrics;
import com.cybershield.model.ThreatSeverity;
import com.cybershield.service.CyberShieldService;
import com.cybershield.util.TimeUtils;

import java.io.IOException;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Scanner;

public class ConsoleController {

    private static final String RESET = "\u001B[0m";
    private static final String BOLD = "\u001B[1m";
    private static final String MAZE_BLUE = "\u001B[94m";
    private static final String PAC_YELLOW = "\u001B[93m";
    private static final String BLINKY_RED = "\u001B[91m";
    private static final String PINKY_MAGENTA = "\u001B[95m";
    private static final String INKY_CYAN = "\u001B[96m";
    private static final String SAFE_GREEN = "\u001B[92m";
    private static final String CLYDE_ORANGE = "\u001B[33m";
    private static final String WHITE = "\u001B[97m";
    private static final String GRAY = "\u001B[90m";

    private final CyberShieldService service;
    private final Scanner scanner;
    private int animFrame = 0;

    public ConsoleController(CyberShieldService service, Scanner scanner) {
        this.service = service;
        this.scanner = scanner;
    }

    public void printBanner() {
        System.out.println(MAZE_BLUE + BOLD + "+========================================================================+" + RESET);
        System.out.println(MAZE_BLUE + "|" + PAC_YELLOW + BOLD + "   ____  _   _ ____  _____ ____  ____  _   _ ___ _____ _     ____       " + MAZE_BLUE + "|" + RESET);
        System.out.println(MAZE_BLUE + "|" + PAC_YELLOW + BOLD + "  / ___|| | | | __ )| ____|  _ \\/ ___|| | | |_ _| ____| |   |  _ \\      " + MAZE_BLUE + "|" + RESET);
        System.out.println(MAZE_BLUE + "|" + PAC_YELLOW + BOLD + " | |    | |_| |  _ \\|  _| | |_) \\___ \\| |_| || ||  _| | |   | | | |     " + MAZE_BLUE + "|" + RESET);
        System.out.println(MAZE_BLUE + "|" + PAC_YELLOW + BOLD + " | |___ |  _  | |_) | |___|  _ < ___) |  _  || || |___| |___| |_| |     " + MAZE_BLUE + "|" + RESET);
        System.out.println(MAZE_BLUE + "|" + PAC_YELLOW + BOLD + "  \\____||_| |_|____/|_____|_| \\_\\____/|_| |_|___|_____|_____|____/      " + MAZE_BLUE + "|" + RESET);
        System.out.println(MAZE_BLUE + "|                                                                        |" + RESET);
        System.out.println(MAZE_BLUE + "|  " + PAC_YELLOW + "  .--.   " + WHITE + "*  *  *  "
                + BLINKY_RED + "/\"\"\\ " + PINKY_MAGENTA + "/\"\"\\ " + INKY_CYAN + "/\"\"\\ " + CLYDE_ORANGE + "/\"\"\\   "
                + WHITE + "ARCADE SOC TERMINAL v1.0   " + MAZE_BLUE + "|" + RESET);
        System.out.println(MAZE_BLUE + "|  " + PAC_YELLOW + " / _.-'  " + WHITE + "         "
                + BLINKY_RED + "|oo| " + PINKY_MAGENTA + "|oo| " + INKY_CYAN + "|oo| " + CLYDE_ORANGE + "|oo|   "
                + GRAY + "Java 21 | Streams | SQLite " + MAZE_BLUE + "|" + RESET);
        System.out.println(MAZE_BLUE + "|  " + PAC_YELLOW + " \\  '-.  " + WHITE + "         "
                + BLINKY_RED + "|/\\| " + PINKY_MAGENTA + "|/\\| " + INKY_CYAN + "|/\\| " + CLYDE_ORANGE + "|/\\|   "
                + SAFE_GREEN + "EAT THREATS, GUARD NETWORK " + MAZE_BLUE + "|" + RESET);
        System.out.println(MAZE_BLUE + "+========================================================================+" + RESET);
    }

    public void printMenu() {
        DashboardSnapshot s = service.captureDashboardSnapshot();
        animFrame = (animFrame + 1) % 24;

        String stateBadge = switch (s.simulationState()) {
            case RUNNING -> SAFE_GREEN + BOLD + "PLAYING" + RESET;
            case PAUSED -> CLYDE_ORANGE + BOLD + "PAUSED " + RESET;
            case STOPPED -> BLINKY_RED + BOLD + "READY! " + RESET;
        };

System.out.println();
        System.out.println(MAZE_BLUE + BOLD + "+------------------------------------------------------------------------+" + RESET);
        System.out.printf(MAZE_BLUE + "| " + WHITE + "1UP SCORE: " + PAC_YELLOW + "%-9d" + WHITE + " HIGH-THREATS: " + BLINKY_RED + "%-7d"
                        + WHITE + " BLOCKED: " + PINKY_MAGENTA + "%-4d" + WHITE + " STATE: %s " + MAZE_BLUE + "|%n" + RESET,
                s.totalEvents(), s.detectedThreats(), s.blockedIpCount(), stateBadge);
        System.out.printf(MAZE_BLUE + "| " + WHITE + "THREADS  : " + INKY_CYAN + "%-9d" + WHITE + " QUEUE: " + CLYDE_ORANGE + "%5d/%-7d"
                        + WHITE + " SPEED  : " + SAFE_GREEN + "%6.1f ev/s      " + MAZE_BLUE + "|%n" + RESET,
                s.activeThreads(), s.queueSize(), s.queueCapacity(), s.eventsPerSecond());

System.out.println(MAZE_BLUE + "| " + renderMiniMaze(s) + MAZE_BLUE + " |" + RESET);
        System.out.println(MAZE_BLUE + "+===========================+============================================+" + RESET);
        System.out.println(MAZE_BLUE + "| " + PAC_YELLOW + "1." + WHITE + " Overview (Scoreboard)  " + MAZE_BLUE + "| " + PAC_YELLOW + "6." + WHITE + " Analytics & Stream Reports              " + MAZE_BLUE + "|" + RESET);
        System.out.println(MAZE_BLUE + "| " + PAC_YELLOW + "2." + WHITE + " Simulation Controls    " + MAZE_BLUE + "| " + PAC_YELLOW + "7." + WHITE + " Export CSV Report                       " + MAZE_BLUE + "|" + RESET);
        System.out.println(MAZE_BLUE + "| " + PAC_YELLOW + "3." + WHITE + " Live Network Monitor   " + MAZE_BLUE + "| " + PAC_YELLOW + "8." + WHITE + " Settings & Database                     " + MAZE_BLUE + "|" + RESET);
        System.out.println(MAZE_BLUE + "| " + PAC_YELLOW + "4." + WHITE + " Ghost Hunt (Threats)   " + MAZE_BLUE + "| " + PAC_YELLOW + "9." + WHITE + " Live Arcade Watch (5s)                  " + MAZE_BLUE + "|" + RESET);
        System.out.println(MAZE_BLUE + "| " + PAC_YELLOW + "5." + WHITE + " Thread & Benchmark     " + MAZE_BLUE + "| " + BLINKY_RED + "0." + WHITE + " GAME OVER (Exit)                        " + MAZE_BLUE + "|" + RESET);
        System.out.println(MAZE_BLUE + "+===========================+============================================+" + RESET);
        System.out.print(PAC_YELLOW + BOLD + "PAC-SHIELD [INSERT COIN / SELECT 0-9] > " + RESET);
    }

    private String renderMiniMaze(DashboardSnapshot s) {
        int width = 70;
        int pacPos = (int) ((s.totalEvents() + animFrame) % (width - 14)) + 2;
        int ghost1 = (pacPos + 12) % (width - 4) + 2;
        int ghost2 = (pacPos + 22) % (width - 4) + 2;
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < width; i++) {
            if (i == 0 || i == width - 1) {
                sb.append(MAZE_BLUE).append("#");
            } else if (i == pacPos) {
                sb.append(PAC_YELLOW).append(animFrame % 2 == 0 ? "C" : "c");
            } else if (i == ghost1) {
                sb.append(BLINKY_RED).append("M");
            } else if (i == ghost2) {
                sb.append(INKY_CYAN).append("W");
            } else if (i % 6 == 0) {
                sb.append(PAC_YELLOW).append("o"); 
            } else if (i % 2 == 0) {
                sb.append(WHITE).append(".");      
            } else {
                sb.append(" ");
            }
        }
        sb.append(RESET);
        return sb.toString();
    }

    public void showOverview() {
        DashboardSnapshot s = service.captureDashboardSnapshot();
        System.out.println("\n" + MAZE_BLUE + BOLD + "+=== [ OVERVIEW SCOREBOARD ] ============================================+" + RESET);
        System.out.printf("  Game State           : %s%n", s.simulationState());
        System.out.printf("  Total Pellets (Evts) : %s%d%s (Suspicious Ghosts: %s%d%s)%n",
                PAC_YELLOW, s.totalEvents(), RESET, BLINKY_RED, s.suspiciousEvents(), RESET);
        System.out.printf("  Detected Threats     : %s%d%s%n", BLINKY_RED, s.detectedThreats(), RESET);
        System.out.printf("  Caged Ghosts (Block) : %s%d%s%n", PINKY_MAGENTA, s.blockedIpCount(), RESET);
        System.out.printf("  Active Lives (Thrds) : %s%d%s%n", INKY_CYAN, s.activeThreads(), RESET);
        System.out.printf("  Bounded Queue        : %d / %d%n", s.queueSize(), s.queueCapacity());
        System.out.printf("  Completed Tasks      : %d%n", s.completedTasks());
        System.out.printf("  Processing Speed     : %s%.1f events/sec%s%n", SAFE_GREEN, s.eventsPerSecond(), RESET);
        System.out.printf("  SQLite High-Score DB : %d events%n", service.getPersistedEventCount());

        System.out.println("\n  " + PAC_YELLOW + BOLD + "Ghost Severity Distribution:" + RESET);
        for (ThreatSeverity sev : ThreatSeverity.values()) {
            long count = s.threatDistribution().getOrDefault(sev, 0L);
            String color = switch (sev) {
                case CRITICAL, HIGH -> BLINKY_RED;
                case MEDIUM -> CLYDE_ORANGE;
                case LOW -> SAFE_GREEN;
            };
            System.out.printf("    %s%-10s%s : %d%n", color, sev.getDisplayName(), RESET, count);
        }
    }

    public void handleSimulationControls() {
        System.out.println("\n" + MAZE_BLUE + BOLD + "+=== [ ARCADE SIMULATION CONTROLS ] =====================================+" + RESET);
        System.out.println("  " + SAFE_GREEN + "[1] Start" + RESET + "   "
                + CLYDE_ORANGE + "[2] Pause" + RESET + "   "
                + INKY_CYAN + "[3] Resume" + RESET + "   "
                + BLINKY_RED + "[4] Stop" + RESET + "   "
                + PAC_YELLOW + "[5] Power-Pellet Burst (+10,000)" + RESET);
        System.out.print(PAC_YELLOW + "Choice > " + RESET);
        String choice = scanner.nextLine().trim();
        switch (choice) {
            case "1" -> {
                service.startSimulation();
                System.out.println(SAFE_GREEN + "READY! Simulation started — Pac-Man is chomping network packets!" + RESET);
            }
            case "2" -> {
                service.pauseSimulation();
                System.out.println(CLYDE_ORANGE + "PAUSED! Ghosts frozen in place." + RESET);
            }
            case "3" -> {
                service.resumeSimulation();
                System.out.println(SAFE_GREEN + "RESUMED! Back in the maze." + RESET);
            }
            case "4" -> {
                service.stopSimulation();
                System.out.println(BLINKY_RED + "STOPPED! Simulation halted." + RESET);
            }
            case "5" -> {
                int accepted = service.generateBurstEvents(10_000);
                System.out.printf(PAC_YELLOW + "POWER PELLET! Injected %d synthetic events into BoundedEventQueue.%n" + RESET, accepted);
            }
            default -> System.out.println(CLYDE_ORANGE + "Cancelled." + RESET);
        }
    }

    public void showLiveMonitor() {
        System.out.println("\n" + MAZE_BLUE + BOLD + "+=== [ LIVE NETWORK MAZE MONITOR ] ======================================+" + RESET);
        System.out.print("Filter keyword (IP/host/details, or Enter for all): ");
        String query = scanner.nextLine().trim().toLowerCase(Locale.ROOT);
        System.out.print("Ghosts only (suspicious)? (y/N): ");
        boolean suspOnly = scanner.nextLine().trim().equalsIgnoreCase("y");

        List<NetworkEvent> events = service.getRecentEvents(200).stream()
                .filter(e -> !suspOnly || e.isSuspicious())
                .filter(e -> query.isEmpty()
                        || e.getSourceIp().toLowerCase(Locale.ROOT).contains(query)
                        || e.getDestinationIp().toLowerCase(Locale.ROOT).contains(query)
                        || e.getSourceHost().toLowerCase(Locale.ROOT).contains(query)
                        || e.getDetails().toLowerCase(Locale.ROOT).contains(query))
                .limit(20)
                .toList();

        System.out.printf("%-13s %-15s %-13s %-9s %-22s %-6s %s%n",
                "TIME", "SOURCE IP", "DEST IP", "HOST", "EVENT TYPE", "RISK", "DETAILS");
        System.out.println(MAZE_BLUE + "-".repeat(100) + RESET);
        for (NetworkEvent e : events) {
            String riskColor = e.getRiskScore() >= 80 ? BLINKY_RED : (e.getRiskScore() >= 40 ? CLYDE_ORANGE : SAFE_GREEN);
            System.out.printf("%-13s %-15s %-13s %-9s %-22s %s%-6d%s %s%n",
                    TimeUtils.formatShort(e.getTimestamp()),
                    e.getSourceIp(),
                    e.getDestinationIp(),
                    e.getSourceHost(),
                    e.getEventType().name(),
                    riskColor, e.getRiskScore(), RESET,
                    e.getDetails());
        }
        if (events.isEmpty()) {
            System.out.println(GRAY + "(Maze is empty! Start simulation or trigger a Power-Pellet 10k burst.)" + RESET);
        }
    }

    public void handleThreatManagement() {
        System.out.println("\n" + MAZE_BLUE + BOLD + "+=== [ GHOST HUNT: THREAT MANAGEMENT ] ==================================+" + RESET);
        List<SecurityAlert> alerts = service.getAlerts();
        System.out.println(PAC_YELLOW + BOLD + "Active Ghosts / Recent Alerts (up to 15):" + RESET);
        System.out.printf("%-19s %-15s %-26s %-10s %-5s %-8s%n",
                "TIMESTAMP", "GHOST IP", "THREAT TYPE", "SEVERITY", "RISK", "STATUS");
        System.out.println(MAZE_BLUE + "-".repeat(90) + RESET);
        alerts.stream().limit(15).forEach(a -> {
            String sevColor = (a.getSeverity() == ThreatSeverity.CRITICAL || a.getSeverity() == ThreatSeverity.HIGH)
                    ? BLINKY_RED : (a.getSeverity() == ThreatSeverity.MEDIUM ? CLYDE_ORANGE : SAFE_GREEN);
            System.out.printf("%-19s %-15s %-26s %s%-10s%s %-5d %-8s%n",
                    TimeUtils.formatFull(a.getTimestamp()),
                    a.getSourceIp(),
                    a.getThreatType(),
                    sevColor, a.getSeverity(), RESET,
                    a.getRiskScore(),
                    service.isIpBlocked(a.getSourceIp()) ? BLINKY_RED + "CAGED" + RESET : SAFE_GREEN + "ROAMING" + RESET);
        });

        List<BlockedIpEntry> blocked = service.getBlockedIps();
        System.out.println("\n" + PINKY_MAGENTA + BOLD + "Caged Ghosts / Blocked IPs (" + blocked.size() + "):" + RESET);
        for (BlockedIpEntry b : blocked) {
            System.out.printf("  [M] %-15s | Risk: %d | %s | %s%n",
                    b.getIpAddress(), b.getRiskScore(), b.isAutoBlocked() ? "Auto" : "Manual", b.getReason());
        }

        System.out.println("\n  [1] Cage (Block) IP   [2] Release (Unblock) IP   [Enter] Back");
        System.out.print(PAC_YELLOW + "Choice > " + RESET);
        String c = scanner.nextLine().trim();
        if ("1".equals(c)) {
            System.out.print("Ghost IP to cage: ");
            String ip = scanner.nextLine().trim();
            if (!ip.isEmpty()) {
                service.blockIp(ip, "Manual Pac-Shield containment", 85);
                System.out.println(BLINKY_RED + "GHOST CAGED! Blocked IP: " + ip + RESET);
            }
        } else if ("2".equals(c)) {
            System.out.print("Ghost IP to release: ");
            String ip = scanner.nextLine().trim();
            if (!ip.isEmpty()) {
                service.unblockIp(ip);
                System.out.println(SAFE_GREEN + "Unblocked IP: " + ip + RESET);
            }
        }
    }

    public void showThreadMonitorAndBenchmark() {
        System.out.println("\n" + MAZE_BLUE + BOLD + "+=== [ THREAD MONITOR & STREAM BENCHMARK ] ==============================+" + RESET);
        DashboardSnapshot s = service.captureDashboardSnapshot();
        var gk = service.getPerimeterGatekeeper();
        System.out.printf("  Active CyberShield Threads: %s%d%s | Queue: %d/%d | Completed Tasks: %d | Speed: %.1f ev/s%n",
                INKY_CYAN, s.activeThreads(), RESET, s.queueSize(), s.queueCapacity(), s.completedTasks(), s.eventsPerSecond());
        System.out.printf("  Semaphore Permits: %s%d/%d%s (Queue: %d) | LongAdder Connection Attempts: %d%n%n",
                PAC_YELLOW, gk.getAvailablePermits(), gk.getMaxPermits(), RESET, gk.getQueueLength(), gk.getTotalAttempts());

        System.out.println(PAC_YELLOW + BOLD + "  Concurrent Audit Checks (ExecutorService.invokeAll + Callable):" + RESET);
        for (String auditLine : service.runConcurrentAuditChecks()) {
            System.out.println("    * " + auditLine);
        }
        System.out.println();

        List<ThreadMetrics> threads = service.getThreadMetrics();
        System.out.printf("%-5s %-24s %-22s %-14s %-7s%n", "ID", "THREAD NAME", "ROLE", "STATE", "DAEMON");
        System.out.println(MAZE_BLUE + "-".repeat(78) + RESET);
        threads.stream().limit(20).forEach(t -> System.out.printf("%-5d %-24s %-22s %-14s %-7s%n",
                t.threadId(), t.threadName(), t.role(), t.state(), t.daemon()));

        System.out.print("\nRun Full Performance Lab (Loop vs Seq/Par Stream vs Multithreaded vs HashMap/ConcurrentHashMap)? (y/N): ");
        if (scanner.nextLine().trim().equalsIgnoreCase("y")) {
            System.out.println(PAC_YELLOW + "Running Performance Lab on 10,000 events..." + RESET);
            var report = service.runPerformanceLabAsync(10_000).join();
            System.out.println(SAFE_GREEN + BOLD + "\n--- Performance Lab Results (" + report.eventCount() + " events) ---" + RESET);
            System.out.printf("  %-26s %-10s %-14s %-10s %s%n", "STRATEGY", "TIME(ms)", "THROUGHPUT", "MEM(MB)", "VS BASELINE");
            for (var entry : report.entries()) {
                System.out.printf("  %-26s %-10.2f %-14.0f %-10.2f %+.1f%%%n",
                        entry.strategyName(), entry.executionTimeMs(), entry.throughputEventsPerSec(),
                        entry.memoryDeltaMb(), entry.improvementPercentVsBaseline());
            }
        }
    }

    public void showAnalytics() {
        System.out.println("\n" + MAZE_BLUE + BOLD + "+=== [ ANALYTICS & STREAM REPORTS ] =====================================+" + RESET);
        Map<Boolean, List<NetworkEvent>> partitioned = service.getPartitionedEvents();
        int normalCount = partitioned.getOrDefault(false, List.of()).size();
        int suspCount = partitioned.getOrDefault(true, List.of()).size();
        long suspKb = service.getSuspiciousBytesTransferred() / 1024L;

        System.out.printf("  PartitioningBy -> Normal Pellets: %s%d%s | Suspicious Ghosts: %s%d%s%n",
                SAFE_GREEN, normalCount, RESET, BLINKY_RED, suspCount, RESET);
        System.out.printf("  Reduce         -> Suspicious Traffic Volume: %d KB%n%n", suspKb);

        System.out.println(PAC_YELLOW + BOLD + "  Events Grouped by Category (groupingBy):" + RESET);
        Map<EventType, Long> byCat = service.getEventsByCategory();
        byCat.forEach((k, v) -> System.out.printf("    %-22s : %d%n", k.name(), v));

        System.out.println("\n" + BLINKY_RED + BOLD + "  Most Wanted Ghosts / Top Suspicious IPs (toMap + sorted + LinkedHashMap):" + RESET);
        LinkedHashMap<String, Double> topIps = service.getTopSuspiciousIps(10);
        if (topIps.isEmpty()) {
            System.out.println(GRAY + "    (None yet)" + RESET);
        } else {
            topIps.forEach((ip, score) -> System.out.printf("    [M] %-16s -> Cumulative Risk: %.1f%n", ip, score));
        }

        System.out.println("\n" + INKY_CYAN + BOLD + "  Top Payload Tags (flatMap):" + RESET);
        service.getTopPayloadTags(8).forEach((tag, count) ->
                System.out.printf("    %-20s : %d%n", tag, count));
    }

    public void handleCsvExport() {
        System.out.println("\n" + MAZE_BLUE + BOLD + "+=== [ CSV REPORT EXPORT ] ==============================================+" + RESET);
        Path eventsPath = Path.of("cybershield-events.csv");
        Path alertsPath = Path.of("cybershield-alerts-report.csv");
        try {
            service.exportCsvReport(eventsPath, alertsPath);
            System.out.println(SAFE_GREEN + "Exported successfully to:" + RESET);
            System.out.println("  - " + eventsPath.toAbsolutePath());
            System.out.println("  - " + alertsPath.toAbsolutePath());
        } catch (IOException e) {
            System.out.println(BLINKY_RED + "Export failed: " + e.getMessage() + RESET);
        }
    }

    public void handleSettings() {
        SecurityConfig cfg = service.getConfig();
        System.out.println("\n" + MAZE_BLUE + BOLD + "+=== [ ARCADE SETTINGS & DATABASE ] =====================================+" + RESET);
        System.out.printf("  1. Virtual Hosts (Producers) : %d%n", cfg.getVirtualHostCount());
        System.out.printf("  2. Simulation Speed (ms)     : %d%n", cfg.getSimulationSpeedMs());
        System.out.printf("  3. Worker Pool Size          : %d%n", cfg.getWorkerPoolSize());
        System.out.printf("  4. Failed Auth Threshold     : %d%n", cfg.getFailedAuthThreshold());
        System.out.printf("  5. Auto-Block Risk Threshold : %d%n", cfg.getAutoBlockRiskThreshold());
        System.out.println("  6. Clear SQLite Database & Reset Telemetry");
        System.out.println("  0. Back");
        System.out.print(PAC_YELLOW + "Select setting to modify > " + RESET);
        String c = scanner.nextLine().trim();
        try {
            switch (c) {
                case "1" -> {
                    System.out.print("New Virtual Host count (1-32): ");
                    int v = Integer.parseInt(scanner.nextLine().trim());
                    service.applySimulationConfig(v, cfg.getSimulationSpeedMs(), cfg.getSuspiciousTrafficRatio());
                    System.out.println(SAFE_GREEN + "Updated virtual hosts to " + cfg.getVirtualHostCount() + RESET);
                }
                case "2" -> {
                    System.out.print("New Simulation Interval in ms (10-5000): ");
                    int v = Integer.parseInt(scanner.nextLine().trim());
                    service.applySimulationConfig(cfg.getVirtualHostCount(), v, cfg.getSuspiciousTrafficRatio());
                    System.out.println(SAFE_GREEN + "Updated simulation speed to " + cfg.getSimulationSpeedMs() + " ms" + RESET);
                }
                case "3" -> {
                    System.out.print("New Worker Pool Size (1-32): ");
                    int v = Integer.parseInt(scanner.nextLine().trim());
                    service.applyWorkerPoolSize(v);
                    System.out.println(SAFE_GREEN + "Resized worker pool to " + cfg.getWorkerPoolSize() + RESET);
                }
                case "4" -> {
                    System.out.print("New Failed Auth Threshold (2-50): ");
                    cfg.setFailedAuthThreshold(Integer.parseInt(scanner.nextLine().trim()));
                    System.out.println(SAFE_GREEN + "Updated threshold." + RESET);
                }
                case "5" -> {
                    System.out.print("New Auto-Block Risk Threshold (50-100): ");
                    cfg.setAutoBlockRiskThreshold(Integer.parseInt(scanner.nextLine().trim()));
                    System.out.println(SAFE_GREEN + "Updated auto-block threshold." + RESET);
                }
                case "6" -> {
                    service.clearDatabaseAndReset();
                    System.out.println(CLYDE_ORANGE + "SQLite database and telemetry cleared." + RESET);
                }
                default -> { }
            }
        } catch (NumberFormatException e) {
            System.out.println(BLINKY_RED + "Invalid number entered." + RESET);
        }
    }

    public void liveWatch() {
        System.out.println("\n" + MAZE_BLUE + BOLD + "+=== [ LIVE ARCADE TELEMETRY WATCH (5 seconds) ] ========================+" + RESET);
        for (int i = 0; i < 5; i++) {
            animFrame = (animFrame + 1) % 24;
            DashboardSnapshot s = service.captureDashboardSnapshot();
            System.out.println("  " + renderMiniMaze(s));
            System.out.printf("  [T+%ds] %-7s | Pellets: %6d | Ghosts: %4d | Caged: %2d | Queue: %4d | Speed: %5.1f ev/s%n",
                    i + 1, s.simulationState(), s.totalEvents(), s.detectedThreats(),
                    s.blockedIpCount(), s.queueSize(), s.eventsPerSecond());
            try {
                Thread.sleep(1000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
    }
}
