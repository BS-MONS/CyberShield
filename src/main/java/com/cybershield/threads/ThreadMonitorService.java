package com.cybershield.threads;

import com.cybershield.model.SystemHealthSnapshot;
import com.cybershield.model.SystemMetricsSnapshot;
import com.cybershield.model.ThreadMetrics;

import java.lang.management.GarbageCollectorMXBean;
import java.lang.management.ManagementFactory;
import java.lang.management.MemoryMXBean;
import java.lang.management.OperatingSystemMXBean;
import java.lang.management.ThreadMXBean;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Monitors live JVM & CyberShield threads, lifecycle states, and deadlock detection.
 * Applies course concepts (JAVA- Threads - Part3.pdf):
 * - Thread lifecycle states via getState(): NEW, RUNNABLE, BLOCKED, WAITING, TIMED_WAITING, TERMINATED
 * - Deadlock detection via ThreadMXBean.findDeadlockedThreads()
 */
public class ThreadMonitorService {

    public List<ThreadMetrics> captureThreadSnapshot() {
        Set<Thread> threads = Thread.getAllStackTraces().keySet();
        return threads.stream()
                .map(t -> new ThreadMetrics(
                        t.threadId(),
                        t.getName(),
                        t.getState(),
                        classifyRole(t.getName()),
                        t.isDaemon(),
                        t.getPriority()
                ))
                .sorted(Comparator
                        .comparing((ThreadMetrics m) -> !m.threadName().startsWith("CyberShield"))
                        .thenComparing(ThreadMetrics::threadName))
                .toList();
    }

    public int countActiveCyberShieldThreads() {
        return (int) Thread.getAllStackTraces().keySet().stream()
                .filter(Thread::isAlive)
                .filter(t -> t.getName().startsWith("CyberShield"))
                .count();
    }

    public SystemMetricsSnapshot captureSystemMetrics(double avgLatencyMicros, double maxLatencyMicros) {
        MemoryMXBean memoryBean = ManagementFactory.getMemoryMXBean();
        long usedMb = memoryBean.getHeapMemoryUsage().getUsed() / (1024L * 1024L);
        long maxMb = Math.max(1L, memoryBean.getHeapMemoryUsage().getMax() / (1024L * 1024L));

        double cpuPercent = 0.0;
        OperatingSystemMXBean osBean = ManagementFactory.getOperatingSystemMXBean();
        if (osBean instanceof com.sun.management.OperatingSystemMXBean sunOs) {
            double load = sunOs.getProcessCpuLoad();
            if (load >= 0.0) {
                cpuPercent = load * 100.0;
            }
        }
        return new SystemMetricsSnapshot(cpuPercent, usedMb, maxMb, avgLatencyMicros, maxLatencyMicros);
    }

    public int detectDeadlockedThreads() {
        ThreadMXBean bean = ManagementFactory.getThreadMXBean();
        long[] deadlocked = bean.findDeadlockedThreads();
        return deadlocked != null ? deadlocked.length : 0;
    }

    /**
     * Counts live threads grouped by Thread.State (NEW, RUNNABLE, BLOCKED, WAITING,
     * TIMED_WAITING, TERMINATED) using EnumMap + Stream groupingBy.
     */
    public Map<Thread.State, Long> countThreadsByState() {
        Map<Thread.State, Long> counts = new EnumMap<>(Thread.State.class);
        for (Thread.State s : Thread.State.values()) {
            counts.put(s, 0L);
        }
        Map<Thread.State, Long> observed = Thread.getAllStackTraces().keySet().stream()
                .collect(Collectors.groupingBy(Thread::getState, Collectors.counting()));
        counts.putAll(observed);
        return counts;
    }

    public String formatThreadLifecycleSummary() {
        Map<Thread.State, Long> counts = countThreadsByState();
        return counts.entrySet().stream()
                .map(e -> e.getKey().name() + "=" + e.getValue())
                .collect(Collectors.joining(" | "));
    }

    public SystemHealthSnapshot captureSystemHealth(
            double avgLatencyMicros,
            boolean dbHealthy,
            long dbSizeKb,
            int queueSize,
            int queueCapacity,
            int droppedEvents,
            int totalErrors) {
        SystemMetricsSnapshot sys = captureSystemMetrics(avgLatencyMicros, 0.0);
        ThreadMXBean threadBean = ManagementFactory.getThreadMXBean();
        long uptimeSec = ManagementFactory.getRuntimeMXBean().getUptime() / 1000L;
        String jvmVer = System.getProperty("java.version", "21");

        long gcCount = 0;
        long gcTimeMs = 0;
        for (GarbageCollectorMXBean gc : ManagementFactory.getGarbageCollectorMXBeans()) {
            long c = gc.getCollectionCount();
            long t = gc.getCollectionTime();
            if (c > 0) gcCount += c;
            if (t > 0) gcTimeMs += t;
        }

        int deadlocked = detectDeadlockedThreads();
        String bottleneck = "Healthy — No bottlenecks detected";
        if (deadlocked > 0) {
            bottleneck = "CRITICAL: " + deadlocked + " deadlocked thread(s) detected!";
        } else if (queueSize > queueCapacity * 0.8) {
            bottleneck = "Queue saturation (>80%) — Increase consumer worker pool size";
        } else if (sys.heapUsedMb() > sys.heapMaxMb() * 0.85) {
            bottleneck = "High heap pressure (>85%) — Consider retention purge";
        } else if (!dbHealthy) {
            bottleneck = "SQLite database health check failed";
        }

        return new SystemHealthSnapshot(
                jvmVer,
                uptimeSec,
                sys.cpuLoadPercent(),
                sys.heapUsedMb(),
                sys.heapMaxMb(),
                gcCount,
                gcTimeMs,
                threadBean.getThreadCount(),
                threadBean.getPeakThreadCount(),
                deadlocked,
                dbHealthy,
                dbSizeKb,
                queueSize,
                queueCapacity,
                droppedEvents,
                totalErrors,
                bottleneck
        );
    }

    private String classifyRole(String name) {
        if (name.startsWith("CyberShield-Sim")) {
            return "Virtual Host Producer";
        } else if (name.startsWith("CyberShield-Worker")) {
            return "Event Consumer Worker";
        } else if (name.startsWith("CyberShield-IO")) {
            return "Async DB / Analytics";
        } else if (name.startsWith("CyberShield-Sched")) {
            return "Scheduled Monitor";
        } else if (name.startsWith("JavaFX")) {
            return "UI Thread";
        }
        return "JVM / System";
    }
}
