package com.cybershield.analytics;

import com.cybershield.config.SecurityConfig;
import com.cybershield.model.EventType;
import com.cybershield.model.LabBenchmarkReport;
import com.cybershield.model.LabBenchmarkReport.BenchmarkEntry;
import com.cybershield.model.NetworkEvent;
import com.cybershield.simulation.VirtualHostTask;
import com.cybershield.util.IpGenerator;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

public class PerformanceLabService {

    public LabBenchmarkReport runFullComparison(int requestedEvents, SecurityConfig config) {
        int eventCount = clampToAvailableMemory(requestedEvents);
        List<NetworkEvent> dataset = buildSyntheticDataset(eventCount, config);

long warm = 0;
        for (int i = 0; i < Math.min(1000, dataset.size()); i++) {
            if (dataset.get(i).isSuspicious()) warm++;
        }
        if (warm < 0) throw new IllegalStateException();

        List<BenchmarkEntry> entries = new ArrayList<>();

BenchmarkEntry loopEntry = measure("1. Traditional For-Loop", eventCount, 0.0, () -> {
            long matches = 0;
            for (int i = 0; i < dataset.size(); i++) {
                NetworkEvent e = dataset.get(i);
                if (e.getRiskScore() >= 40 && heavyCheck(e) > 0) {
                    matches++;
                }
            }
            return matches;
        });
        entries.add(loopEntry);
        double baselineMs = Math.max(0.001, loopEntry.executionTimeMs());

entries.add(measure("2. Sequential Stream", eventCount, baselineMs, () ->
                dataset.stream()
                        .filter(e -> e.getRiskScore() >= 40)
                        .mapToLong(this::heavyCheck)
                        .filter(v -> v > 0)
                        .count()
        ));

entries.add(measure("3. Parallel Stream", eventCount, baselineMs, () ->
                dataset.parallelStream()
                        .filter(e -> e.getRiskScore() >= 40)
                        .mapToLong(this::heavyCheck)
                        .filter(v -> v > 0)
                        .count()
        ));

entries.add(measure("4. Multithreaded Executor", eventCount, baselineMs, () ->
                runMultithreadedCount(dataset)
        ));

entries.add(measure("5a. Synchronized HashMap", eventCount, baselineMs, () ->
                runSynchronizedHashMap(dataset)
        ));

entries.add(measure("5b. ConcurrentHashMap", eventCount, baselineMs, () ->
                runConcurrentHashMap(dataset)
        ));

        return new LabBenchmarkReport(Instant.now(), eventCount, entries);
    }

    private int clampToAvailableMemory(int requested) {
        long maxHeapBytes = Runtime.getRuntime().maxMemory();
        long freeBytes = Runtime.getRuntime().freeMemory();
        
        if (requested >= 1_000_000 && maxHeapBytes < 512L * 1024L * 1024L && freeBytes < 300L * 1024L * 1024L) {
            return 250_000;
        }
        return Math.max(1_000, Math.min(1_000_000, requested));
    }

    private List<NetworkEvent> buildSyntheticDataset(int count, SecurityConfig config) {
        List<NetworkEvent> list = new ArrayList<>(count);
        int hosts = Math.max(1, config.getVirtualHostCount());
        Instant base = Instant.now();
        List<String> normalTags = List.of("tls", "internal");
        List<String> suspTags = List.of("ssh", "brute-force");

        for (int i = 0; i < count; i++) {
            boolean susp = (i % 5 == 0);
            NetworkEvent ev = new NetworkEvent(
                    "lab-" + i,
                    base,
                    susp ? "172.16.1." + (50 + (i % 10)) : IpGenerator.randomInternalHostIp(i % hosts),
                    "10.0.10." + (10 + (i % 5) * 10),
                    "WKSTN-" + ((i % hosts) + 1),
                    susp ? 22 : 443,
                    susp ? EventType.AUTH_FAILURE : EventType.HTTP_REQUEST,
                    susp ? 150_000L : 2_048L,
                    susp ? suspTags : normalTags,
                    "Lab event",
                    susp ? 75 : 10,
                    susp
            );
            list.add(ev);
        }
        return list;
    }

    private BenchmarkEntry measure(String name, int eventCount, double baselineMs, Callable<Long> task) {
        long memBefore = usedMemoryBytes();
        long start = System.nanoTime();
        long matched;
        try {
            matched = task.call();
        } catch (Exception e) {
            throw new RuntimeException("Benchmark failed for " + name, e);
        }
        long end = System.nanoTime();
        long memAfter = usedMemoryBytes();

        double ms = Math.max(0.01, (end - start) / 1_000_000.0);
        double throughput = eventCount / (ms / 1000.0);
        double memDeltaMb = Math.max(0.0, (memAfter - memBefore) / (1024.0 * 1024.0));
        double improvement = baselineMs > 0.0 ? ((baselineMs - ms) / baselineMs) * 100.0 : 0.0;

        return new BenchmarkEntry(name, ms, throughput, memDeltaMb, improvement, matched);
    }

    private long runMultithreadedCount(List<NetworkEvent> dataset) throws Exception {
        int threads = Math.max(2, Runtime.getRuntime().availableProcessors());
        int chunkSize = Math.max(1, dataset.size() / threads);
        List<Callable<Long>> tasks = new ArrayList<>();
        for (int start = 0; start < dataset.size(); start += chunkSize) {
            int from = start;
            int to = Math.min(dataset.size(), start + chunkSize);
            tasks.add(() -> {
                long c = 0;
                for (int i = from; i < to; i++) {
                    NetworkEvent e = dataset.get(i);
                    if (e.getRiskScore() >= 40 && heavyCheck(e) > 0) {
                        c++;
                    }
                }
                return c;
            });
        }
        try (ExecutorService pool = Executors.newFixedThreadPool(threads)) {
            List<Future<Long>> futures = pool.invokeAll(tasks);
            long total = 0;
            for (Future<Long> f : futures) {
                total += f.get();
            }
            return total;
        }
    }

    private long runSynchronizedHashMap(List<NetworkEvent> dataset) throws Exception {
        Map<String, Long> map = new HashMap<>();
        Object lock = new Object();
        int threads = 4;
        int chunkSize = Math.max(1, dataset.size() / threads);
        List<Callable<Long>> tasks = new ArrayList<>();
        for (int start = 0; start < dataset.size(); start += chunkSize) {
            int from = start;
            int to = Math.min(dataset.size(), start + chunkSize);
            tasks.add(() -> {
                long count = 0;
                for (int i = from; i < to; i++) {
                    NetworkEvent e = dataset.get(i);
                    synchronized (lock) {
                        map.merge(e.getSourceIp(), 1L, Long::sum);
                    }
                    count++;
                }
                return count;
            });
        }
        try (ExecutorService pool = Executors.newFixedThreadPool(threads)) {
            for (Future<Long> f : pool.invokeAll(tasks)) {
                f.get();
            }
        }
        return map.size();
    }

    private long runConcurrentHashMap(List<NetworkEvent> dataset) throws Exception {
        ConcurrentHashMap<String, Long> map = new ConcurrentHashMap<>();
        int threads = 4;
        int chunkSize = Math.max(1, dataset.size() / threads);
        List<Callable<Long>> tasks = new ArrayList<>();
        for (int start = 0; start < dataset.size(); start += chunkSize) {
            int from = start;
            int to = Math.min(dataset.size(), start + chunkSize);
            tasks.add(() -> {
                for (int i = from; i < to; i++) {
                    map.merge(dataset.get(i).getSourceIp(), 1L, Long::sum);
                }
                return (long) (to - from);
            });
        }
        try (ExecutorService pool = Executors.newFixedThreadPool(threads)) {
            for (Future<Long> f : pool.invokeAll(tasks)) {
                f.get();
            }
        }
        return map.size();
    }

    private long heavyCheck(NetworkEvent e) {
        double acc = e.getRiskScore();
        for (int i = 0; i < 12; i++) {
            acc = Math.sqrt(acc * acc + e.getPort() + i);
        }
        return (long) acc;
    }

    private long usedMemoryBytes() {
        Runtime rt = Runtime.getRuntime();
        return rt.totalMemory() - rt.freeMemory();
    }
}
