package com.cybershield.simulation;

import com.cybershield.concurrency.BoundedEventQueue;
import com.cybershield.concurrency.PerimeterGatekeeper;
import com.cybershield.config.SecurityConfig;
import com.cybershield.model.NetworkEvent;
import com.cybershield.model.SimulationState;
import com.cybershield.util.IpGenerator;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Predicate;

public class NetworkSimulator {

    private final BoundedEventQueue eventQueue;
    private final PerimeterGatekeeper gatekeeper;
    private final SecurityConfig config;
    private final Predicate<String> isIpBlocked;

    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicBoolean paused = new AtomicBoolean(false);
    private final Object pauseMonitor = new Object();
    private final List<Thread> hostThreads = new ArrayList<>();
    private volatile SimulationState state = SimulationState.STOPPED;

    public NetworkSimulator(
            BoundedEventQueue eventQueue,
            PerimeterGatekeeper gatekeeper,
            SecurityConfig config,
            Predicate<String> isIpBlocked) {
        this.eventQueue = eventQueue;
        this.gatekeeper = gatekeeper;
        this.config = config;
        this.isIpBlocked = isIpBlocked;
    }

    public synchronized void start() {
        if (state == SimulationState.RUNNING) {
            return;
        }
        if (state == SimulationState.PAUSED) {
            resume();
            return;
        }

        running.set(true);
        paused.set(false);
        state = SimulationState.RUNNING;
        hostThreads.clear();

        int hostCount = config.getVirtualHostCount();
        for (int i = 0; i < hostCount; i++) {
            VirtualHostTask task = new VirtualHostTask(
                    i,
                    eventQueue,
                    gatekeeper,
                    config,
                    running::get,
                    paused::get,
                    pauseMonitor,
                    isIpBlocked
            );
            Thread thread = new Thread(task, "CyberShield-Sim-" + (i + 1));
            thread.setDaemon(true);
            hostThreads.add(thread);
            thread.start();
        }
    }

    public synchronized void pause() {
        if (state == SimulationState.RUNNING) {
            paused.set(true);
            state = SimulationState.PAUSED;
        }
    }

    public synchronized void resume() {
        if (state == SimulationState.PAUSED) {
            paused.set(false);
            state = SimulationState.RUNNING;
            synchronized (pauseMonitor) {
                pauseMonitor.notifyAll();
            }
        }
    }

    public synchronized void stop() {
        if (state == SimulationState.STOPPED) {
            return;
        }
        running.set(false);
        paused.set(false);
        state = SimulationState.STOPPED;
        synchronized (pauseMonitor) {
            pauseMonitor.notifyAll();
        }
        for (Thread t : hostThreads) {
            t.interrupt();
        }
        for (Thread t : hostThreads) {
            try {
                t.join(500);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        hostThreads.clear();
    }

    public synchronized void restartIfRunning() {
        if (state == SimulationState.RUNNING) {
            stop();
            start();
        }
    }

public int generateBurst(int count) {
        int accepted = 0;
        int hosts = Math.max(1, config.getVirtualHostCount());
        for (int i = 0; i < count; i++) {
            int hostIdx = i % hosts;
            String hostName = "WKSTN-" + String.format("%02d", hostIdx + 1);
            String hostIp = IpGenerator.randomInternalHostIp(hostIdx);
            NetworkEvent event = VirtualHostTask.generateEvent(hostIdx, hostName, hostIp, config);
            if (eventQueue.offer(event)) {
                accepted++;
            }
        }
        return accepted;
    }

    public SimulationState getState() {
        return state;
    }
}
