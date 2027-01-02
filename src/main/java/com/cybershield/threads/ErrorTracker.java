package com.cybershield.threads;

import com.cybershield.util.TimeUtils;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Tracks runtime and worker-recovery errors across CyberShield.
 * Applies course concepts:
 * - Exception.pdf: static block & shared counter, final constant & method, try/catch/finally
 * - JAVA- Chap1_List.pdf: ArrayList recent history + HashMap counts by component
 */
public class ErrorTracker {

    public static final int MAX_HISTORY_SIZE = 100;
    private static final AtomicInteger GLOBAL_ERROR_COUNT = new AtomicInteger(0);
    private static final String DEFAULT_COMPONENT = "Unknown";

    static {
        GLOBAL_ERROR_COUNT.set(0);
    }

    private final List<String> recentErrors = Collections.synchronizedList(new ArrayList<>());
    private final HashMap<String, Integer> errorsByComponent = new HashMap<>();
    private final AtomicInteger totalErrors = new AtomicInteger(0);
    private final AtomicInteger recoveredWorkerErrors = new AtomicInteger(0);

    public static int getGlobalErrorCount() {
        return GLOBAL_ERROR_COUNT.get();
    }

    public void recordError(String component, String message) {
        String safeComponent = (component != null && !component.isBlank()) ? component : DEFAULT_COMPONENT;
        String safeMsg = "Unknown error";
        try {
            if (message != null) {
                safeMsg = message.replaceAll("[\\r\\n]", " ");
            }
        } catch (RuntimeException ex) {
            safeMsg = "Error message sanitization failed: " + ex.getMessage();
        } finally {
            totalErrors.incrementAndGet();
            GLOBAL_ERROR_COUNT.incrementAndGet();
        }

        String entry = String.format("[%s] %s: %s", TimeUtils.formatFull(Instant.now()), safeComponent, safeMsg);
        synchronized (recentErrors) {
            recentErrors.add(0, entry);
            if (recentErrors.size() > MAX_HISTORY_SIZE) {
                recentErrors.remove(recentErrors.size() - 1);
            }
            if (errorsByComponent.containsKey(safeComponent)) {
                errorsByComponent.put(safeComponent, errorsByComponent.get(safeComponent) + 1);
            } else {
                errorsByComponent.put(safeComponent, 1);
            }
        }
    }

    public void recordWorkerRecovery(String workerName, Throwable cause) {
        recoveredWorkerErrors.incrementAndGet();
        String causeInfo = cause != null
                ? cause.getClass().getSimpleName() + ": " + cause.getMessage()
                : "UnknownThrowable";
        recordError("WorkerRecovery-" + workerName, causeInfo);
    }

    public List<String> getRecentErrorsSnapshot() {
        synchronized (recentErrors) {
            return new ArrayList<>(recentErrors);
        }
    }

    public Map<String, Integer> getErrorsByComponentSnapshot() {
        synchronized (recentErrors) {
            return new HashMap<>(errorsByComponent);
        }
    }

    public final String formatSummary() {
        return "Errors=" + totalErrors.get()
                + " | RecoveredWorkers=" + recoveredWorkerErrors.get()
                + " | Components=" + getErrorsByComponentSnapshot().size();
    }

    public int getTotalErrors() {
        return totalErrors.get();
    }

    public int getRecoveredWorkerErrors() {
        return recoveredWorkerErrors.get();
    }

    public void clear() {
        synchronized (recentErrors) {
            recentErrors.clear();
            errorsByComponent.clear();
        }
        totalErrors.set(0);
        recoveredWorkerErrors.set(0);
    }
}
