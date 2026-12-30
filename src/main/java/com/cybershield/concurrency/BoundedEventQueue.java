package com.cybershield.concurrency;

import com.cybershield.model.NetworkEvent;

import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

public class BoundedEventQueue {

    private final BlockingQueue<NetworkEvent> queue;
    private final int capacity;
    private final AtomicInteger enqueuedCount = new AtomicInteger(0);
    private final AtomicInteger processedCount = new AtomicInteger(0);
    private final AtomicInteger droppedCount = new AtomicInteger(0);

    public BoundedEventQueue(int capacity) {
        if (capacity <= 0) {
            throw new IllegalArgumentException("Queue capacity must be positive");
        }
        this.capacity = capacity;
        this.queue = new ArrayBlockingQueue<>(capacity);
    }

    public boolean offer(NetworkEvent event) {
        if (event == null) {
            return false;
        }
        boolean accepted = queue.offer(event);
        if (accepted) {
            enqueuedCount.incrementAndGet();
        } else {
            droppedCount.incrementAndGet();
        }
        return accepted;
    }

    public boolean offer(NetworkEvent event, long timeout, TimeUnit unit) throws InterruptedException {
        if (event == null) {
            return false;
        }
        boolean accepted = queue.offer(event, timeout, unit);
        if (accepted) {
            enqueuedCount.incrementAndGet();
        } else {
            droppedCount.incrementAndGet();
        }
        return accepted;
    }

    public NetworkEvent poll(long timeout, TimeUnit unit) throws InterruptedException {
        return queue.poll(timeout, unit);
    }

    public void markProcessed() {
        processedCount.incrementAndGet();
    }

    public int size() {
        return queue.size();
    }

    public int getCapacity() {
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
