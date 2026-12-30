package com.cybershield.concurrency;

import java.util.concurrent.Semaphore;
import java.util.concurrent.atomic.LongAdder;

public class PerimeterGatekeeper {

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

    public void connectBlocking() throws InterruptedException {
        totalAttempts.increment();
        semaphore.acquire();
    }

    public void disconnect() {
        semaphore.release();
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
