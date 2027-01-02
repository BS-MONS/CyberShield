package com.cybershield.threads;

import com.cybershield.exceptions.InvalidQueueCapacityException;
import com.cybershield.model.NetworkEvent;

import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Thread-safe bounded Producer-Consumer queue.
 * Applies course concepts:
 * - Exception.pdf: static block & shared counter, final capacity, custom unchecked exception
 *   (InvalidQueueCapacityException), try/catch/finally, throw & throws
 * - JAVA- Chap1.pdf: Encapsulation & Single Responsibility Principle
 */
public class BoundedEventQueue {

    private static final AtomicInteger CREATED_QUEUES = new AtomicInteger(0);
    public static final int DEFAULT_CAPACITY = 15_000;

    static {
        CREATED_QUEUES.set(0);
    }

    private final BlockingQueue<NetworkEvent> queue;
    private final int capacity;
    private final AtomicInteger enqueuedCount = new AtomicInteger(0);
    private final AtomicInteger processedCount = new AtomicInteger(0);
    private final AtomicInteger droppedCount = new AtomicInteger(0);

    public BoundedEventQueue() {
        this(DEFAULT_CAPACITY);
    }

    public BoundedEventQueue(int capacity) {
        if (capacity <= 0) {
            throw new InvalidQueueCapacityException(capacity);
        }
        this.capacity = capacity;
        this.queue = new ArrayBlockingQueue<>(capacity);
        CREATED_QUEUES.incrementAndGet();
    }

    public static int getCreatedQueueCount() {
        return CREATED_QUEUES.get();
    }

    public boolean offer(NetworkEvent event) {
        if (event == null) {
            return false;
        }
        boolean accepted = false;
        try {
            accepted = queue.offer(event);
            return accepted;
        } finally {
            if (accepted) {
                enqueuedCount.incrementAndGet();
            } else {
                droppedCount.incrementAndGet();
            }
        }
    }

    public boolean offer(NetworkEvent event, long timeout, TimeUnit unit) throws InterruptedException {
        if (event == null) {
            return false;
        }
        boolean accepted = false;
        try {
            accepted = queue.offer(event, timeout, unit);
            return accepted;
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw ex;
        } finally {
            if (accepted) {
                enqueuedCount.incrementAndGet();
            } else {
                droppedCount.incrementAndGet();
            }
        }
    }

    public NetworkEvent poll(long timeout, TimeUnit unit) throws InterruptedException {
        try {
            return queue.poll(timeout, unit);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw ex;
        }
    }

    public final void markProcessed() {
        processedCount.incrementAndGet();
    }

    public int size() {
        return queue.size();
    }

    public final int getCapacity() {
        return capacity;
    }

    public int getEnqueuedCount() {
        return enqueuedCount.get();
    }

    public int getProcessedCount() {
        return processedCount.get();
    }

    public int getDroppedCount() {
        return droppedCount.get();
    }

    public void clear() {
        queue.clear();
    }

    public void resetCounters() {
        enqueuedCount.set(0);
        processedCount.set(0);
        droppedCount.set(0);
    }
}
