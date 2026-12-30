package com.cybershield.engine;

import com.cybershield.concurrency.BoundedEventQueue;
import com.cybershield.concurrency.PerimeterGatekeeper;
import com.cybershield.concurrency.ThreadPoolManager;
import com.cybershield.config.SecurityConfig;
import com.cybershield.detection.RiskScoringEngine;
import com.cybershield.model.EventType;
import com.cybershield.model.NetworkEvent;
import com.cybershield.repository.AlertRepository;
import com.cybershield.repository.BlockedIpRepository;
import com.cybershield.repository.DatabaseManager;
import com.cybershield.repository.EventRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.CleanupMode;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.*;

class ConcurrencyAndEngineTest {

    @TempDir(cleanup = CleanupMode.NEVER)
    Path tempDir;

    private ThreadPoolManager poolManager;
    private EventProcessingEngine engine;
    private BoundedEventQueue queue;

    @BeforeEach
    void setUp() {
        String dbPath = tempDir.resolve("test-cybershield.db").toString();
        DatabaseManager db = new DatabaseManager(dbPath);
        SecurityConfig config = new SecurityConfig();
        config.setWorkerPoolSize(4);

        queue = new BoundedEventQueue(12_000);
        poolManager = new ThreadPoolManager(4);
        engine = new EventProcessingEngine(
                queue,
                poolManager,
                config,
                new RiskScoringEngine(),
                new EventRepository(db),
                new AlertRepository(db),
                new BlockedIpRepository(db)
        );
    }

    @AfterEach
    void tearDown() {
        engine.stopConsumers();
        poolManager.shutdown();
    }

    @Test
    void boundedQueueEnforcesCapacityLimit() {
        BoundedEventQueue smallQueue = new BoundedEventQueue(3);
        for (int i = 0; i < 5; i++) {
            smallQueue.offer(NetworkEvent.create("192.168.1.1", "10.0.10.10", "H1", 80,
                    EventType.HTTP_REQUEST, 100, List.of("http"), "test"));
        }
        assertEquals(3, smallQueue.size());
        assertEquals(3, smallQueue.getEnqueuedCount());
        assertEquals(2, smallQueue.getDroppedCount());
    }

    @Test
    void concurrentProducersAndConsumersProcessTenThousandEventsSafely() throws InterruptedException {
        engine.startConsumers();

        int producerThreads = 4;
        int eventsPerProducer = 2_500; 
        CountDownLatch producersDone = new CountDownLatch(producerThreads);
        ExecutorService producers = Executors.newFixedThreadPool(producerThreads);

        for (int p = 0; p < producerThreads; p++) {
            final int producerId = p;
            producers.submit(() -> {
                try {
                    for (int i = 0; i < eventsPerProducer; i++) {
                        NetworkEvent ev = NetworkEvent.create(
                                "192.168.1." + (10 + producerId),
                                "10.0.10.10",
                                "WKSTN-" + producerId,
                                443,
                                i % 10 == 0 ? EventType.FIREWALL_PROBE : EventType.HTTP_REQUEST,
                                1024,
                                List.of("test"),
                                "concurrent"
                        );
                        queue.offer(ev, 200, TimeUnit.MILLISECONDS);
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                } finally {
                    producersDone.countDown();
                }
            });
        }

        assertTrue(producersDone.await(15, TimeUnit.SECONDS));
        producers.shutdown();

long deadline = System.currentTimeMillis() + 10_000;
        while (engine.getTotalProcessedEvents() < 10_000 && System.currentTimeMillis() < deadline) {
            Thread.sleep(50);
        }

        assertEquals(10_000L, engine.getTotalProcessedEvents());
        assertEquals(4, engine.getEventCountByIp().size());
        assertFalse(engine.getChronologicalHistorySnapshot().isEmpty());
    }

    @Test
    void blockAndUnblockIpUpdatesThreadSafeState() {
        String ip = "172.16.9.99";
        assertFalse(engine.isIpBlocked(ip));

        engine.blockIp(ip, "Test containment", 90, false);
        assertTrue(engine.isIpBlocked(ip));
        assertEquals(1, engine.getBlockedIpsSnapshot().size());

        engine.unblockIp(ip);
        assertFalse(engine.isIpBlocked(ip));
        assertTrue(engine.getBlockedIpsSnapshot().isEmpty());
    }

    @Test
    void semaphoreGatekeeperAndInvokeAllWorkTogether() throws Exception {
        PerimeterGatekeeper gatekeeper = new PerimeterGatekeeper(2);
        assertTrue(gatekeeper.tryConnect());
        assertTrue(gatekeeper.tryConnect());
        assertFalse(gatekeeper.tryConnect());
        assertEquals(0, gatekeeper.getAvailablePermits());
        assertEquals(3L, gatekeeper.getTotalAttempts());

        gatekeeper.disconnect();
        assertEquals(1, gatekeeper.getAvailablePermits());

        var futures = poolManager.invokeAllCallables(List.of(
                () -> "check-1",
                () -> "check-2"
        ));
        assertEquals("check-1", futures.get(0).get());
        assertEquals("check-2", futures.get(1).get());
    }
}
