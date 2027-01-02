package com.cybershield.threads;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Explicit locking and deadlock-avoidance utilities built on java.util.concurrent.locks.
 * Applies course concepts (JAVA- Threads - Part3.pdf):
 * - Fair ReentrantLock(true) with unlock() always in finally (p.14-17, p.32-34)
 * - Interruptible lock acquisition via lockInterruptibly() & isHeldByCurrentThread() (p.18-20)
 * - Targeted wakeups via separate Condition objects (notFull / notEmpty) using await()/signal()
 *   instead of notifyAll() (p.21-27)
 * - Deadlock avoidance via tryLock(timeout, TimeUnit) with safe rollback (p.40-43)
 */
public class SecureLockCoordinator<T> {

    private final ReentrantLock lock = new ReentrantLock(true);
    private final Condition notFull = lock.newCondition();
    private final Condition notEmpty = lock.newCondition();
    private final Deque<T> buffer;
    private final int maxCapacity;
    private int protectedCount = 0;

    public SecureLockCoordinator(int maxCapacity) {
        if (maxCapacity <= 0) {
            throw new IllegalArgumentException("maxCapacity must be > 0");
        }
        this.maxCapacity = maxCapacity;
        this.buffer = new ArrayDeque<>(maxCapacity);
    }

    /**
     * Increments a shared counter under a fair ReentrantLock with guaranteed finally unlock.
     */
    public int incrementCount() {
        lock.lock();
        try {
            protectedCount++;
            return protectedCount;
        } finally {
            lock.unlock();
        }
    }

    public int getProtectedCount() {
        lock.lock();
        try {
            return protectedCount;
        } finally {
            lock.unlock();
        }
    }

    /**
     * Runs an action while holding the lock interruptibly; unlocks only if held by current thread.
     */
    public boolean executeInterruptibly(Runnable action) throws InterruptedException {
        if (action == null) {
            return false;
        }
        lock.lockInterruptibly();
        try {
            action.run();
            return true;
        } finally {
            if (lock.isHeldByCurrentThread()) {
                lock.unlock();
            }
        }
    }

    /**
     * Bounded enqueue waking ONLY a waiting consumer via notEmpty.signal().
     */
    public void put(T item) throws InterruptedException {
        lock.lock();
        try {
            while (buffer.size() >= maxCapacity) {
                notFull.await();
            }
            buffer.addLast(item);
            notEmpty.signal();
        } finally {
            lock.unlock();
        }
    }

    /**
     * Bounded dequeue waking ONLY a waiting producer via notFull.signal().
     */
    public T take() throws InterruptedException {
        lock.lock();
        try {
            while (buffer.isEmpty()) {
                notEmpty.await();
            }
            T item = buffer.removeFirst();
            notFull.signal();
            return item;
        } finally {
            lock.unlock();
        }
    }

    public int size() {
        lock.lock();
        try {
            return buffer.size();
        } finally {
            lock.unlock();
        }
    }

    public boolean isFair() {
        return lock.isFair();
    }

    /**
     * Deadlock-avoidant dual-lock execution using tryLock(timeout, TimeUnit) and clean rollback.
     * Prevents circular-wait deadlocks even when called with opposite lock orders (A,B) vs (B,A).
     */
    public static boolean executeWithTwoLocks(
            ReentrantLock first,
            ReentrantLock second,
            long timeoutMs,
            int maxAttempts,
            Runnable criticalSection) throws InterruptedException {
        int attempts = Math.max(1, maxAttempts);
        for (int i = 0; i < attempts; i++) {
            boolean firstAcquired = false;
            boolean secondAcquired = false;
            try {
                firstAcquired = first.tryLock(timeoutMs, TimeUnit.MILLISECONDS);
                if (!firstAcquired) {
                    continue;
                }
                secondAcquired = second.tryLock(timeoutMs, TimeUnit.MILLISECONDS);
                if (secondAcquired) {
                    criticalSection.run();
                    return true;
                }
            } finally {
                if (secondAcquired && second.isHeldByCurrentThread()) {
                    second.unlock();
                }
                if (firstAcquired && first.isHeldByCurrentThread()) {
                    first.unlock();
                }
            }
            Thread.sleep(5);
        }
        return false;
    }
}
