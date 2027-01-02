package com.cybershield.threads;

import java.util.concurrent.Semaphore;
import java.util.concurrent.atomic.LongAdder;

/**
 * Rate-limits concurrent network host connections using a fair Semaphore and LongAdder.
 * Applies course concepts (JAVA- Threads - Part4.pdf):
 * - Semaphore(permits, fair) with availablePermits(), acquire(), acquire(n), release(), release(n)
 * - tryAcquire() non-blocking admission control + LongAdder attempt counting (SiteWeb pattern)
 * - getQueueLength() monitoring for waiting threads
 * - Dual-Semaphore strict alternation (Ping-Pong pattern: Semaphore(1) + Semaphore(0))
 */
public class PerimeterGatekeeper {

    /**
     * Two-semaphore coordinator enforcing strict alternating scan -> analyze phases
     * (course: JAVA- Threads - Part4.pdf p.20-21).
     */
    public static class PhaseAlternator {
        private final Semaphore scanPermit = new Semaphore(1);
        private final Semaphore analyzePermit = new Semaphore(0);

        public void runScanPhase(Runnable action) throws InterruptedException {
            scanPermit.acquire();
            try {
                action.run();
            } finally {
                analyzePermit.release();
            }
        }

        public void runAnalyzePhase(Runnable action) throws InterruptedException {
            analyzePermit.acquire();
            try {
                action.run();
            } finally {
                scanPermit.release();
            }
        }

        public int availableScanPermits() {
            return scanPermit.availablePermits();
        }

        public int availableAnalyzePermits() {
            return analyzePermit.availablePermits();
        }
    }

    private final int maxPermits;
    private final Semaphore semaphore;
    private final LongAdder totalAttempts = new LongAdder();

    public PerimeterGatekeeper(int maxPermits) {
        this.maxPermits = Math.max(1, maxPermits);
        this.semaphore = new Semaphore(this.maxPermits, true);
    }

    public boolean tryConnect() {
        totalAttempts.increment();
        return semaphore.tryAcquire();
    }

    /**
     * Acquires one permit non-blockingly and guarantees release in finally even if action throws.
     */
    public boolean executeWithPermit(Runnable action) {
        if (action == null || !tryConnect()) {
            return false;
        }
        try {
            action.run();
            return true;
        } finally {
            disconnect();
        }
    }

    public void connectBlocking() throws InterruptedException {
        connectBlocking(1);
    }

    /**
     * Acquires multiple permits atomically (course: JAVA- Threads - Part4.pdf p.8).
     */
    public void connectBlocking(int permits) throws InterruptedException {
        int clamped = Math.max(1, permits);
        totalAttempts.increment();
        semaphore.acquire(clamped);
    }

    public void disconnect() {
        disconnect(1);
    }

    public void disconnect(int permits) {
        semaphore.release(Math.max(1, permits));
    }

    public int getAvailablePermits() {
        return semaphore.availablePermits();
    }

    public int getActiveConnections() {
        return maxPermits - semaphore.availablePermits();
    }

    public int getQueueLength() {
        return semaphore.getQueueLength();
    }

    public long getTotalAttempts() {
        return totalAttempts.longValue();
    }

    public int getMaxPermits() {
        return maxPermits;
    }
}
