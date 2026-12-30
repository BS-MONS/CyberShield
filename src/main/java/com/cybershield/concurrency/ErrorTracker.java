package com.cybershield.concurrency;

import com.cybershield.util.TimeUtils;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

public class ErrorTracker {

    private final List<String> recentErrors = Collections.synchronizedList(new ArrayList<>());
    private final AtomicInteger totalErrors = new AtomicInteger(0);
    private final AtomicInteger recoveredWorkerErrors = new AtomicInteger(0);

    public void recordError(String component, String message) {
        totalErrors.incrementAndGet();
        String safeMsg = message != null ? message.replaceAll("[\\r\\n]", " ") : "Unknown error";
        String entry = String.format("[%s] %s: %s", TimeUtils.formatFull(Instant.now()), component, safeMsg);
        synchronized (recentErrors) {
            recentErrors.add(0, entry);
            if (recentErrors.size() > 100) {
                recentErrors.remove(recentErrors.size() - 1);
            }
        }
    }

    public void recordWorkerRecovery(String workerName, Throwable cause) {
        recoveredWorkerErrors.incrementAndGet();
        recordError("WorkerRecovery-" + workerName, cause.getClass().getSimpleName() + ": " + cause.getMessage());
    }

    public List<String> getRecentErrorsSnapshot() {
        synchronized (recentErrors) {
            return new ArrayList<>(recentErrors);
        }
    }

    public int getTotalErrors() {
        return totalErrors.get();
    }

    public int getRecoveredWorkerErrors() {
        return recoveredWorkerErrors.get();
    }

    public void clear() {
        recentErrors.clear();
        totalErrors.set(0);
        recoveredWorkerErrors.set(0);
    }
}
