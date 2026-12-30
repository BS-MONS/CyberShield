package com.cybershield.analytics;

import com.cybershield.concurrency.BoundedEventQueue;
import com.cybershield.concurrency.ThreadMonitorService;
import com.cybershield.config.SecurityConfig;
import com.cybershield.detection.IpActivityState;
import com.cybershield.detection.RiskScoringEngine;
import com.cybershield.model.NetworkEvent;
import com.cybershield.model.SystemMetricsSnapshot;
import com.cybershield.simulation.VirtualHostTask;
import com.cybershield.util.IpGenerator;

import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.DoubleConsumer;

public class StressTestService {

    public record StressTestResult(
            int targetEvents,
            int processedEvents,
            int droppedEvents,
            int suspiciousDetected,
            double elapsedMs,
            double throughputEventsPerSec,
            double avgLatencyMicros,
            double cpuLoadPercent,
            long heapUsedMb,
            int maxQueueDepth,
            boolean cancelled
    ) {
    }

    public StressTestResult runStressTest(
            int requestedEvents,
            int producerThreads,
            int consumerThreads,
            int virtualDevices,
            int delayMicros,
            SecurityConfig config,
            AtomicBoolean cancelFlag,
            DoubleConsumer progressCallback) {

        int targetEvents = clampToSafeResourceLimit(requestedEvents);
        int producers = Math.max(1, Math.min(16, producerThreads));
        int consumers = Math.max(1, Math.min(16, consumerThreads));
        int devices = Math.max(1, Math.min(64, virtualDevices));

        BoundedEventQueue queue = new BoundedEventQueue(Math.min(50_000, Math.max(5_000, targetEvents / 10)));
        ConcurrentHashMap<String, IpActivityState> ipMap = new ConcurrentHashMap<>();
        RiskScoringEngine scorer = new RiskScoringEngine();
        ThreadMonitorService monitor = new ThreadMonitorService();

        AtomicLong processed = new AtomicLong(0);
        AtomicLong suspicious = new AtomicLong(0);
        AtomicLong latencyNanos = new AtomicLong(0);
        AtomicInteger maxQueueDepth = new AtomicInteger(0);
        AtomicBoolean producersDone = new AtomicBoolean(false);

        long startNanos = System.nanoTime();
        ExecutorService prodPool = Executors.newFixedThreadPool(producers);
        ExecutorService consPool = Executors.newFixedThreadPool(consumers);
        CountDownLatch prodLatch = new CountDownLatch(producers);
        CountDownLatch consLatch = new CountDownLatch(consumers);

        for (int c = 0; c < consumers; c++) {
            consPool.submit(() -> {
                try {
                    while (!cancelFlag.get() && (!producersDone.get() || queue.size() > 0)) {
                        NetworkEvent ev = queue.poll(20, TimeUnit.MILLISECONDS);
                        if (ev != null) {
                            long t0 = System.nanoTime();
                            IpActivityState st = ipMap.computeIfAbsent(ev.getSourceIp(), IpActivityState::new);
                            st.recordEvent(ev, config.getTimeWindowSeconds());
                            var res = scorer.assess(ev, st, config);
                            if (res.triggered() || ev.isSuspicious()) {
                                suspicious.incrementAndGet();
                            }
                            latencyNanos.addAndGet(System.nanoTime() - t0);
                            long p = processed.incrementAndGet();
                            if (progressCallback != null && p % 500 == 0) {
                                progressCallback.accept(Math.min(1.0, (double) p / targetEvents));
                            }
                        }
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                } finally {
                    consLatch.countDown();
                }
            });
        }

        int perProducer = targetEvents / producers;
        int remainder = targetEvents % producers;

        for (int p = 0; p < producers; p++) {
            final int count = perProducer + (p == 0 ? remainder : 0);
            final int pIdx = p;
            prodPool.submit(() -> {
                try {
                    for (int i = 0; i < count && !cancelFlag.get(); i++) {
                        int hostIdx = (pIdx * 7 + i) % devices;
                        NetworkEvent ev = VirtualHostTask.generateEvent(
                                hostIdx, "STRESS-" + hostIdx, IpGenerator.randomInternalHostIp(hostIdx), config);
                        queue.offer(ev, 10, TimeUnit.MILLISECONDS);
                        maxQueueDepth.accumulateAndGet(queue.size(), Math::max);
                        if (delayMicros > 0 && i % 50 == 0) {
                            Thread.sleep(0, Math.min(999_999, delayMicros * 1000));
                        }
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                } finally {
                    prodLatch.countDown();
                }
            });
        }

        try {
            prodLatch.await(120, TimeUnit.SECONDS);
            producersDone.set(true);
            consLatch.await(60, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            prodPool.shutdownNow();
            consPool.shutdownNow();
        }

        long endNanos = System.nanoTime();
        double elapsedMs = Math.max(0.1, (endNanos - startNanos) / 1_000_000.0);
        long procCount = processed.get();
        double throughput = procCount / (elapsedMs / 1000.0);
        double avgLatencyUs = procCount > 0 ? (latencyNanos.get() / (double) procCount) / 1_000.0 : 0.0;
        SystemMetricsSnapshot sys = monitor.captureSystemMetrics(avgLatencyUs, 0.0);
        if (progressCallback != null) {
            progressCallback.accept(1.0);
        }

        return new StressTestResult(
                targetEvents,
                (int) procCount,
                queue.getDroppedCount(),
                (int) suspicious.get(),
                elapsedMs,
                throughput,
                avgLatencyUs,
                sys.cpuLoadPercent(),
                sys.heapUsedMb(),
                maxQueueDepth.get(),
                cancelFlag.get()
        );
    }

    private int clampToSafeResourceLimit(int requested) {
        long maxHeapMb = Runtime.getRuntime().maxMemory() / (1024L * 1024L);
        if (requested >= 5_000_000 && maxHeapMb < 1024) {
            return 1_000_000;
        }
        return Math.max(1_000, Math.min(5_000_000, requested));
    }
}
