package com.cybershield.concurrency;

import java.util.Collection;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;

public class ThreadPoolManager {

    private volatile ExecutorService workerPool;
    private final ExecutorService asyncIoPool;
    private final ExecutorService callablePool;
    private final ScheduledExecutorService scheduler;
    private final AtomicInteger workerThreadSeq = new AtomicInteger(1);
    private final AtomicInteger ioThreadSeq = new AtomicInteger(1);
    private final AtomicInteger callableThreadSeq = new AtomicInteger(1);
    private final AtomicInteger schedulerThreadSeq = new AtomicInteger(1);
    private final AtomicInteger completedTasks = new AtomicInteger(0);

    public ThreadPoolManager(int workerPoolSize) {
        this.workerPool = createWorkerPool(workerPoolSize);
        this.asyncIoPool = Executors.newFixedThreadPool(2, namedFactory("CyberShield-IO-", ioThreadSeq, true));
        this.callablePool = Executors.newFixedThreadPool(2, namedFactory("CyberShield-Compute-", callableThreadSeq, true));
        this.scheduler = Executors.newScheduledThreadPool(2, namedFactory("CyberShield-Sched-", schedulerThreadSeq, true));
    }

    private ExecutorService createWorkerPool(int size) {
        int clamped = Math.max(1, Math.min(32, size));
        return Executors.newFixedThreadPool(clamped, namedFactory("CyberShield-Worker-", workerThreadSeq, false));
    }

    private ThreadFactory namedFactory(String prefix, AtomicInteger seq, boolean daemon) {
        return r -> {
            Thread t = new Thread(r, prefix + seq.getAndIncrement());
            t.setDaemon(daemon);
            return t;
        };
    }

    public Future<?> submitWorker(Runnable task) {
        return workerPool.submit(() -> {
            try {
                task.run();
            } finally {
                completedTasks.incrementAndGet();
            }
        });
    }

    public <T> Future<T> submitCallable(Callable<T> task) {
        return callablePool.submit(() -> {
            try {
                return task.call();
            } finally {
                completedTasks.incrementAndGet();
            }
        });
    }

    public <T> List<Future<T>> invokeAllCallables(Collection<? extends Callable<T>> tasks) throws InterruptedException {
        List<Future<T>> futures = callablePool.invokeAll(tasks);
        completedTasks.addAndGet(tasks.size());
        return futures;
    }

    public CompletableFuture<Void> runAsyncIo(Runnable task) {
        return CompletableFuture.runAsync(() -> {
            try {
                task.run();
            } finally {
                completedTasks.incrementAndGet();
            }
        }, asyncIoPool);
    }

    public <T> CompletableFuture<T> supplyAsyncIo(Supplier<T> supplier) {
        return CompletableFuture.supplyAsync(() -> {
            try {
                return supplier.get();
            } finally {
                completedTasks.incrementAndGet();
            }
        }, asyncIoPool);
    }

    public ScheduledFuture<?> scheduleAtFixedRate(Runnable command, long initialDelayMs, long periodMs) {
        return scheduler.scheduleAtFixedRate(command, initialDelayMs, periodMs, TimeUnit.MILLISECONDS);
    }

    public synchronized void resizeWorkerPool(int newSize) {
        ExecutorService oldPool = this.workerPool;
        this.workerPool = createWorkerPool(newSize);
        shutdownPoolGracefully(oldPool, 2);
    }

    public int getCompletedTasks() {
        return completedTasks.get();
    }

    public void incrementCompletedTasks() {
        completedTasks.incrementAndGet();
    }

    public void shutdown() {
        shutdownPoolGracefully(workerPool, 3);
        shutdownPoolGracefully(asyncIoPool, 3);
        shutdownPoolGracefully(callablePool, 2);
        shutdownPoolGracefully(scheduler, 2);
    }

    private void shutdownPoolGracefully(ExecutorService pool, int timeoutSeconds) {
        if (pool == null || pool.isShutdown()) {
            return;
        }
        pool.shutdown();
        try {
            if (!pool.awaitTermination(timeoutSeconds, TimeUnit.SECONDS)) {
                pool.shutdownNow();
            }
        } catch (InterruptedException e) {
            pool.shutdownNow();
            Thread.currentThread().interrupt();
        }
    }
}
