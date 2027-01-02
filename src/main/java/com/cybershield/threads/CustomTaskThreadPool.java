package com.cybershield.threads;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;

/**
 * Custom bounded thread pool built from scratch using Runnable workers and ArrayBlockingQueue.
 * Demonstrates the core mechanics behind ExecutorService and why reusing a fixed set of
 * worker threads avoids exhausting native OS threads (JAVA- Threads - Part2.pdf p.2-9).
 */
public class CustomTaskThreadPool {

    private final BlockingQueue<Runnable> taskQueue;
    private final List<PoolWorker> workers = new ArrayList<>();
    private final List<Thread> workerThreads = new ArrayList<>();
    private boolean isStopped = false;

    public CustomTaskThreadPool(int numThreads, int maxNoOfTasks) {
        if (numThreads <= 0) {
            throw new IllegalArgumentException("numThreads must be > 0");
        }
        if (maxNoOfTasks <= 0) {
            throw new IllegalArgumentException("maxNoOfTasks must be > 0");
        }
        this.taskQueue = new ArrayBlockingQueue<>(maxNoOfTasks);
        for (int i = 0; i < numThreads; i++) {
            PoolWorker worker = new PoolWorker(taskQueue);
            workers.add(worker);
            Thread t = new Thread(worker, "CyberShield-CustomPool-" + (i + 1));
            t.setDaemon(true);
            workerThreads.add(t);
            t.start();
        }
    }

    public synchronized boolean execute(Runnable task) {
        if (this.isStopped) {
            throw new IllegalStateException("CustomTaskThreadPool is stopped");
        }
        return this.taskQueue.offer(task);
    }

    public synchronized void waitUntilAllTasksFinished() {
        while (!this.taskQueue.isEmpty()) {
            try {
                Thread.sleep(5);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
    }

    public synchronized void stop() {
        this.isStopped = true;
        for (PoolWorker worker : workers) {
            worker.doStop();
        }
        for (Thread t : workerThreads) {
            try {
                t.join(500);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }

    public synchronized boolean isStopped() {
        return this.isStopped;
    }

    public int getQueuedTaskCount() {
        return this.taskQueue.size();
    }

    public int getWorkerCount() {
        return this.workers.size();
    }

    private static final class PoolWorker implements Runnable {
        private Thread currentThread = null;
        private final BlockingQueue<Runnable> queue;
        private boolean stopped = false;

        PoolWorker(BlockingQueue<Runnable> queue) {
            this.queue = queue;
        }

        @Override
        public void run() {
            synchronized (this) {
                this.currentThread = Thread.currentThread();
            }
            while (!isStopped()) {
                try {
                    Runnable task = queue.take();
                    task.run();
                } catch (InterruptedException e) {
                    if (isStopped()) {
                        break;
                    }
                    Thread.currentThread().interrupt();
                    break;
                } catch (RuntimeException ignored) {
                    // Isolate failing task so worker thread survives (JAVA- Threads.pdf p.23).
                }
            }
        }

        synchronized void doStop() {
            this.stopped = true;
            if (this.currentThread != null) {
                this.currentThread.interrupt();
            }
        }

        synchronized boolean isStopped() {
            return this.stopped;
        }
    }
}
