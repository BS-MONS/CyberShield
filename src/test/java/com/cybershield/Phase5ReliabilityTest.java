package com.cybershield;

import com.cybershield.analytics.MapsBenchmarkService;
import com.cybershield.analytics.StressTestService;
import com.cybershield.config.SecurityConfig;
import com.cybershield.model.EventType;
import com.cybershield.model.NetworkEvent;
import com.cybershield.model.SystemHealthSnapshot;
import com.cybershield.repository.DatabaseManager;
import com.cybershield.repository.EventRepository;
import com.cybershield.service.CyberShieldService;
import com.cybershield.util.InputValidator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.CleanupMode;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.*;

class Phase5ReliabilityTest {

    @TempDir(cleanup = CleanupMode.NEVER)
    Path tempDir;

    @Test
    void inputValidatorBlocksInvalidIpsAndUnsafePaths() {
        assertTrue(InputValidator.isValidIpv4("192.168.1.10"));
        assertFalse(InputValidator.isValidIpv4("999.999.1.1"));
        assertFalse(InputValidator.isValidIpv4("172.16.1.1; DROP TABLE"));

        assertThrows(IllegalArgumentException.class,
                () -> InputValidator.validateSafeExportPath(Path.of("../evil/../../file.csv")));
        assertNotNull(InputValidator.validateSafeExportPath(Path.of("safe-report_1.pdf")));
    }

    @Test
    void databaseBackupRestoreAndRetentionWorkCleanly() throws Exception {
        Path dbFile = tempDir.resolve("main.db");
        Path backupFile = tempDir.resolve("backup.db");
        DatabaseManager db = new DatabaseManager(dbFile.toString());
        EventRepository repo = new EventRepository(db);

        for (int i = 0; i < 150; i++) {
            repo.save(NetworkEvent.create("192.168.1.10", "10.0.10.10", "H1", 443,
                    EventType.HTTP_REQUEST, 500, List.of("tls"), "db test"));
        }
        assertTrue(db.isHealthy());
        assertEquals(150L, repo.count());

        db.backupDatabase(backupFile);
        assertTrue(Files.exists(backupFile));

        db.enforceMaxEventRows(100);
        assertEquals(100L, repo.count());

        db.restoreDatabase(backupFile);
        assertEquals(150L, repo.count());
    }

    @Test
    void mapsBenchmarkComparesAllFiveImplementationsConsistently() {
        MapsBenchmarkService mapsBench = new MapsBenchmarkService();
        var entries = mapsBench.runMapComparison(5_000);
        assertEquals(5, entries.size());
        for (var e : entries) {
            assertTrue(e.insertMs() >= 0.0);
            assertTrue(e.lookupMs() >= 0.0);
            assertTrue(e.concurrentAccessMs() >= 0.0);
            assertTrue(e.finalSize() > 0);
        }
    }

    @Test
    void stressTestProcessesTenThousandEventsWithoutDeadlocks() {
        StressTestService stress = new StressTestService();
        SecurityConfig cfg = new SecurityConfig();
        AtomicBoolean cancel = new AtomicBoolean(false);

        var res = stress.runStressTest(10_000, 4, 4, 10, 0, cfg, cancel, null);
        assertFalse(res.cancelled());
        assertEquals(10_000, res.processedEvents() + res.droppedEvents());
        assertTrue(res.throughputEventsPerSec() > 1_000.0);
    }

    @Test
    void enduranceStabilityTestReportsZeroDeadlocksAndHealthyMemory() throws InterruptedException {
        CyberShieldService service = new CyberShieldService(tempDir.resolve("endurance.db").toString());
        try {
            service.applySimulationConfig(6, 25, 0.25);
            service.startSimulation();
            Thread.sleep(3_000); 
            service.stopSimulation();

            SystemHealthSnapshot health = service.captureSystemHealth();
            assertEquals(0, health.deadlockedThreadCount());
            assertTrue(health.databaseHealthy());
            assertTrue(health.heapUsedMb() < health.heapMaxMb());
            assertTrue(service.captureDashboardSnapshot().totalEvents() > 100);
        } finally {
            service.shutdown();
        }
    }
}
