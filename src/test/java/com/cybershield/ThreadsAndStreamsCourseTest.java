package com.cybershield;

import com.cybershield.model.EventType;
import com.cybershield.model.NetworkEvent;
import com.cybershield.streams.StreamAnalyticsService;
import com.cybershield.threads.CustomTaskThreadPool;
import com.cybershield.threads.EventHandoffChannel;
import com.cybershield.threads.PerimeterGatekeeper;
import com.cybershield.threads.SecureLockCoordinator;
import com.cybershield.threads.ThreadMonitorService;
import com.cybershield.threads.ThreadPoolManager;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.Callable;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.ReentrantLock;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;

class ThreadsAndStreamsCourseTest {

    private NetworkEvent buildEvent(String srcIp, String host, EventType type, int risk, boolean suspicious, long bytes) {
        NetworkEvent e = NetworkEvent.create(srcIp, "10.0.0.10", host, 443, type, bytes, List.of("test"), "course-test");
        e.setRiskScore(risk);
        e.setSuspicious(suspicious);
        return e;
    }

    @Test
    void testStreamsPart1AndPart2Operations() {
        StreamAnalyticsService analytics = new StreamAnalyticsService();
        List<NetworkEvent> events = List.of(
                buildEvent("10.0.0.2", "H1", EventType.HTTP_REQUEST, 10, false, 100),
                buildEvent("10.0.0.1", "H2", EventType.PORT_SCAN, 55, true, 500),
                buildEvent("10.0.0.2", "H3", EventType.AUTH_FAILURE, 80, true, 1200),
                buildEvent("10.0.0.3", "H4", EventType.PRIVILEGE_ESCALATION, 95, true, 2000)
        );

        // distinct + sorted
        assertEquals(List.of("10.0.0.1", "10.0.0.2", "10.0.0.3"), analytics.getDistinctSourceIps(events));

        // skip + limit pagination (sorted descending: 95, 80, 55, 10)
        List<NetworkEvent> page1 = analytics.paginateEvents(events, 1, 2);
        assertEquals(2, page1.size());
        assertEquals(55, page1.get(0).getRiskScore());
        assertEquals(10, page1.get(1).getRiskScore());

        // peek tracing
        List<String> auditLog = new ArrayList<>();
        List<String> traced = analytics.traceHighRiskPipeline(events, 80, auditLog);
        assertEquals(2, traced.size());
        assertEquals(4, auditLog.size());
        assertTrue(auditLog.get(0).startsWith("FILTERED:"));
        assertTrue(auditLog.get(1).startsWith("MAPPED:"));

        // forEach
        List<String> suspiciousHosts = new ArrayList<>();
        analytics.forEachSuspiciousEvent(events, e -> suspiciousHosts.add(e.getSourceHost()));
        assertEquals(List.of("H2", "H3", "H4"), suspiciousHosts);

        // average / min / max
        assertEquals(60.0, analytics.getAverageRiskScore(events), 0.001);
        assertEquals(10, analytics.getMinRiskScore(events));
        assertEquals(95, analytics.getMaxRiskScore(events));

        // max(Comparator) + ifPresent
        List<String> topHost = new ArrayList<>();
        Optional<NetworkEvent> highest = analytics.findHighestRiskEvent(events, e -> topHost.add(e.getSourceHost()));
        assertTrue(highest.isPresent());
        assertEquals(List.of("H4"), topHost);

        // findFirst / findAny
        assertEquals("H3", analytics.findFirstCriticalEvent(events, 75).orElseThrow().getSourceHost());
        assertTrue(analytics.findAnySuspiciousEvent(events).isPresent());

        // anyMatch / allMatch / noneMatch
        assertTrue(analytics.hasAnyCriticalThreat(events, 90));
        assertFalse(analytics.allEventsWithinRiskLimit(events, 80));
        assertTrue(analytics.allEventsWithinRiskLimit(events, 100));
        assertFalse(analytics.hasNoSuspiciousEvents(events));
        assertTrue(analytics.hasNoSuspiciousEvents(List.of(events.get(0))));

        // groupingBy + averagingDouble
        Map<EventType, Double> avgByType = analytics.averageRiskByEventType(events);
        assertEquals(80.0, avgByType.get(EventType.AUTH_FAILURE), 0.001);

        // object reduce summary
        StreamAnalyticsService.RiskSummary summary = analytics.buildRiskSummary(events);
        assertEquals(4, summary.eventCount());
        assertEquals(240, summary.totalRisk());
        assertEquals(3800L, summary.totalBytes());
        assertEquals("H1 - H2 - H3 - H4", summary.label());

        // Single-use stream rule
        Stream<String> singleUse = Stream.of("a", "b");
        assertEquals(2L, singleUse.count());
        assertThrows(IllegalStateException.class, singleUse::count);
    }

    @Test
    void testCustomTaskThreadPoolAndExecutorExtensions() throws Exception {
        CustomTaskThreadPool customPool = new CustomTaskThreadPool(3, 20);
        AtomicInteger done = new AtomicInteger(0);
        for (int i = 0; i < 10; i++) {
            final int idx = i;
            assertTrue(customPool.execute(() -> {
                if (idx == 4) {
                    throw new RuntimeException("Isolated task failure");
                }
                done.incrementAndGet();
            }));
        }
        customPool.waitUntilAllTasksFinished();
        customPool.stop();
        assertTrue(customPool.isStopped());
        assertEquals(9, done.get());

        ThreadPoolManager manager = new ThreadPoolManager(2);
        try {
            CountDownLatch executed = new CountDownLatch(1);
            manager.executeWorker(executed::countDown);
            assertTrue(executed.await(2, TimeUnit.SECONDS));

            Future<?> runnableFuture = manager.submitRunnableFuture(() -> {});
            runnableFuture.get(2, TimeUnit.SECONDS);
            assertTrue(runnableFuture.isDone());

            List<Callable<String>> callables = List.of(
                    () -> { Thread.sleep(40); return "slow"; },
                    () -> "fast"
            );
            String firstResult = manager.invokeAnyCallable(callables);
            assertNotNull(firstResult);
            assertTrue(firstResult.equals("fast") || firstResult.equals("slow"));
        } finally {
            manager.shutdown();
        }
    }

    @Test
    void testMonitorHandoffBarrierAndConcurrentMapSync() throws Exception {
        EventHandoffChannel<Integer> channel = new EventHandoffChannel<>();

        // Synchronized counter: 2 threads x 5000 = 10000
        Thread t1 = new Thread(() -> { for (int i = 0; i < 5000; i++) channel.incrementCounter(); });
        Thread t2 = new Thread(() -> { for (int i = 0; i < 5000; i++) channel.incrementCounter(); });
        t1.start();
        t2.start();
        t1.join();
        t2.join();
        assertEquals(10_000, channel.getCounter());

        // wait()/notify() 1-slot handoff
        List<Integer> received = Collections.synchronizedList(new ArrayList<>());
        Thread producer = new Thread(() -> {
            try {
                for (int i = 1; i <= 5; i++) {
                    channel.publish(i);
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        });
        Thread consumer = new Thread(() -> {
            try {
                for (int i = 1; i <= 5; i++) {
                    received.add(channel.receive());
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        });
        producer.start();
        consumer.start();
        producer.join(3000);
        consumer.join(3000);
        assertEquals(List.of(1, 2, 3, 4, 5), received);

        // notifyAll() start barrier
        CountDownLatch released = new CountDownLatch(3);
        for (int i = 0; i < 3; i++) {
            new Thread(() -> {
                try {
                    channel.awaitStartSignal();
                    released.countDown();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }).start();
        }
        Thread.sleep(30);
        channel.broadcastStartSignal();
        assertTrue(released.await(2, TimeUnit.SECONDS));

        // synchronized(map) check-then-act on ConcurrentHashMap
        ConcurrentHashMap<String, String> map = new ConcurrentHashMap<>();
        Runnable toggleTask = () -> {
            for (int i = 0; i < 2000; i++) {
                EventHandoffChannel.toggleKeySafely(map, "k", "v");
            }
        };
        Thread m1 = new Thread(toggleTask);
        Thread m2 = new Thread(toggleTask);
        m1.start();
        m2.start();
        m1.join();
        m2.join();
        // Total toggles = 4000 (even), so key must be absent with zero race drift.
        assertFalse(map.containsKey("k"));
    }

    @Test
    void testReentrantLockConditionsAndDeadlockAvoidance() throws Exception {
        SecureLockCoordinator<String> coordinator = new SecureLockCoordinator<>(2);
        assertTrue(coordinator.isFair());

        Thread t1 = new Thread(() -> { for (int i = 0; i < 5000; i++) coordinator.incrementCount(); });
        Thread t2 = new Thread(() -> { for (int i = 0; i < 5000; i++) coordinator.incrementCount(); });
        t1.start();
        t2.start();
        t1.join();
        t2.join();
        assertEquals(10_000, coordinator.getProtectedCount());

        AtomicInteger ran = new AtomicInteger(0);
        assertTrue(coordinator.executeInterruptibly(ran::incrementAndGet));
        assertEquals(1, ran.get());

        // Dual Condition bounded buffer
        List<String> consumed = Collections.synchronizedList(new ArrayList<>());
        Thread p = new Thread(() -> {
            try {
                for (int i = 1; i <= 5; i++) {
                    coordinator.put("EVT-" + i);
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        });
        Thread c = new Thread(() -> {
            try {
                for (int i = 1; i <= 5; i++) {
                    consumed.add(coordinator.take());
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        });
        p.start();
        c.start();
        p.join(3000);
        c.join(3000);
        assertEquals(List.of("EVT-1", "EVT-2", "EVT-3", "EVT-4", "EVT-5"), consumed);

        // Deadlock avoidance with opposite lock orders via tryLock(timeout)
        ReentrantLock lockA = new ReentrantLock();
        ReentrantLock lockB = new ReentrantLock();
        AtomicInteger bothSucceeded = new AtomicInteger(0);
        Thread d1 = new Thread(() -> {
            try {
                if (SecureLockCoordinator.executeWithTwoLocks(lockA, lockB, 50, 20, bothSucceeded::incrementAndGet)) {
                    assertFalse(lockA.isHeldByCurrentThread());
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        });
        Thread d2 = new Thread(() -> {
            try {
                if (SecureLockCoordinator.executeWithTwoLocks(lockB, lockA, 50, 20, bothSucceeded::incrementAndGet)) {
                    assertFalse(lockB.isHeldByCurrentThread());
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        });
        d1.start();
        d2.start();
        d1.join(3000);
        d2.join(3000);
        assertEquals(2, bothSucceeded.get());
    }

    @Test
    void testSemaphoreBulkPermitsPingPongAndLifecycleMonitor() throws Exception {
        PerimeterGatekeeper gate = new PerimeterGatekeeper(4);
        gate.connectBlocking(2);
        assertEquals(2, gate.getAvailablePermits());
        gate.disconnect(2);
        assertEquals(4, gate.getAvailablePermits());

        // executeWithPermit must release even on exception
        assertThrows(IllegalStateException.class, () ->
                gate.executeWithPermit(() -> { throw new IllegalStateException("boom"); }));
        assertEquals(4, gate.getAvailablePermits());

        // Dual-semaphore Ping-Pong strict alternation
        PerimeterGatekeeper.PhaseAlternator alternator = new PerimeterGatekeeper.PhaseAlternator();
        List<String> sequence = Collections.synchronizedList(new ArrayList<>());
        Thread scanner = new Thread(() -> {
            try {
                for (int i = 0; i < 4; i++) {
                    alternator.runScanPhase(() -> sequence.add("SCAN"));
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        });
        Thread analyzer = new Thread(() -> {
            try {
                for (int i = 0; i < 4; i++) {
                    alternator.runAnalyzePhase(() -> sequence.add("ANALYZE"));
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        });
        scanner.start();
        analyzer.start();
        scanner.join(3000);
        analyzer.join(3000);
        assertEquals(List.of("SCAN", "ANALYZE", "SCAN", "ANALYZE", "SCAN", "ANALYZE", "SCAN", "ANALYZE"), sequence);

        // Thread lifecycle state monitor
        ThreadMonitorService monitor = new ThreadMonitorService();
        Map<Thread.State, Long> states = monitor.countThreadsByState();
        assertEquals(Thread.State.values().length, states.size());
        assertTrue(states.get(Thread.State.RUNNABLE) >= 1L);
        assertTrue(monitor.formatThreadLifecycleSummary().contains("RUNNABLE="));
    }
}
