package com.cybershield.threads;

import java.util.concurrent.ConcurrentHashMap;

/**
 * Intrinsic monitor coordination utilities for CyberShield threads.
 * Applies course concepts:
 * - JAVA- Threads.pdf p.34-42: synchronized counter & synchronized(map) atomic check-then-act
 *   on ConcurrentHashMap (preventing lost updates and null removals under contention)
 * - JAVA- Threads - Part2.pdf p.32-38: wait()/notify() 1-slot Producer-Consumer monitor
 *   (ExempleCalcule pattern) and wait()/notifyAll() start barrier (Terrain pattern)
 */
public class EventHandoffChannel<T> {

    private T slot;
    private boolean hasValue = false;
    private boolean startSignaled = false;
    private int synchronizedCounter = 0;

    /**
     * Thread-safe 1-slot producer handoff using synchronized + while(condition) wait() + notify().
     */
    public synchronized void publish(T value) throws InterruptedException {
        while (hasValue) {
            wait();
        }
        this.slot = value;
        this.hasValue = true;
        notify();
    }

    /**
     * Thread-safe 1-slot consumer receive using synchronized + while(!condition) wait() + notify().
     */
    public synchronized T receive() throws InterruptedException {
        while (!hasValue) {
            wait();
        }
        T value = this.slot;
        this.slot = null;
        this.hasValue = false;
        notify();
        return value;
    }

    /**
     * Multi-thread start gate using notifyAll() (course: JAVA- Threads - Part2.pdf p.38).
     */
    public synchronized void awaitStartSignal() throws InterruptedException {
        while (!startSignaled) {
            wait();
        }
    }

    public synchronized void broadcastStartSignal() {
        this.startSignaled = true;
        notifyAll();
    }

    public synchronized void resetStartSignal() {
        this.startSignaled = false;
    }

    /**
     * Synchronized counter increment preventing race conditions (course: JAVA- Threads.pdf p.34).
     */
    public int incrementCounter() {
        synchronized (this) {
            synchronizedCounter++;
            return synchronizedCounter;
        }
    }

    public synchronized int getCounter() {
        return synchronizedCounter;
    }

    /**
     * Atomic check-then-act toggle on a ConcurrentHashMap locking explicitly on the map instance
     * (course: JAVA- Threads.pdf p.42).
     *
     * @return true if the key was newly inserted, false if it was already present and removed.
     */
    public static boolean toggleKeySafely(ConcurrentHashMap<String, String> map, String key, String value) {
        synchronized (map) {
            if (map.containsKey(key)) {
                map.remove(key);
                return false;
            } else {
                map.put(key, value);
                return true;
            }
        }
    }
}
