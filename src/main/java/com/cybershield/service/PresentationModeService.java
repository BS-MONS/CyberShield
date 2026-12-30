package com.cybershield.service;

import com.cybershield.model.SimulationScenario;

import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;

public class PresentationModeService {

    public record DemoStage(int index, String title, String narrative, SimulationScenario scenario, boolean triggerBurst) {
    }

    private static final List<DemoStage> STAGES = List.of(
            new DemoStage(1, "Stage 1/6: Normal Network Baseline",
                    "Virtual hosts generate routine HTTP, DNS, and successful authentication events via Producer Threads -> BlockingQueue.",
                    SimulationScenario.NORMAL_ACTIVITY, false),
            new DemoStage(2, "Stage 2/6: Brute-Force Authentication Attack",
                    "Simulating repeated SSH login failures. Sliding-window FailedAuthDetector & ConcurrentHashMap track per-IP attempts.",
                    SimulationScenario.BRUTE_FORCE_AUTH, false),
            new DemoStage(3, "Stage 3/6: Abnormal Data Exfiltration",
                    "Simulating high-volume outbound payloads. Welford behavioral profiling & Statistical Z-Score detect traffic deviations.",
                    SimulationScenario.ABNORMAL_TRAFFIC, false),
            new DemoStage(4, "Stage 4/6: Multi-Vector Coordinated Threats & Auto-Response",
                    "Triggering port scans + privilege escalation. Hybrid AI Engine correlates incidents and auto-blocks/isolates hostile IPs.",
                    SimulationScenario.MULTI_VECTOR_THREATS, true),
            new DemoStage(5, "Stage 5/6: High-Load Stress & Stream Analytics",
                    "Injecting 10,000+ synthetic events. Worker threads drain BoundedEventQueue while Streams compute rankings & aggregations.",
                    SimulationScenario.HIGH_LOAD_STRESS, true),
            new DemoStage(6, "Stage 6/6: Presentation Complete",
                    "All Java Streams, Maps, Threads, and Hybrid AI subsystems demonstrated cleanly. Ready for Q&A.",
                    SimulationScenario.NORMAL_ACTIVITY, false)
    );

    private final CyberShieldService service;
    private ScheduledExecutorService scheduler;
    private ScheduledFuture<?> task;
    private final AtomicInteger stageIndex = new AtomicInteger(0);
    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicBoolean paused = new AtomicBoolean(false);
    private volatile Consumer<DemoStage> onStageChanged;

    public PresentationModeService(CyberShieldService service) {
        this.service = service;
    }

    public void setOnStageChanged(Consumer<DemoStage> listener) {
        this.onStageChanged = listener;
    }

    public synchronized void start() {
        if (running.get()) {
            resume();
            return;
        }
        stageIndex.set(0);
        running.set(true);
        paused.set(false);
        service.startSimulation();

        scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "CyberShield-Demo-Runner");
            t.setDaemon(true);
            return t;
        });

        applyCurrentStage();
        task = scheduler.scheduleAtFixedRate(() -> {
            if (!running.get() || paused.get()) {
                return;
            }
            int next = stageIndex.incrementAndGet();
            if (next >= STAGES.size()) {
                stop();
                return;
            }
            applyCurrentStage();
        }, 6, 6, TimeUnit.SECONDS);
    }

    private void applyCurrentStage() {
        int idx = Math.min(stageIndex.get(), STAGES.size() - 1);
        DemoStage stage = STAGES.get(idx);
        service.setSimulationScenario(stage.scenario());
        if (stage.triggerBurst()) {
            service.generateBurstEvents(2_500);
        }
        if (onStageChanged != null) {
            onStageChanged.accept(stage);
        }
    }

    public void pause() {
        paused.set(true);
        service.pauseSimulation();
    }

    public void resume() {
        paused.set(false);
        service.resumeSimulation();
    }

    public void restart() {
        stop();
        start();
    }

    public synchronized void skipStage() {
        if (!running.get()) {
            return;
        }
        int next = stageIndex.incrementAndGet();
        if (next >= STAGES.size()) {
            stop();
            return;
        }
        applyCurrentStage();
    }

    public synchronized void stop() {
        running.set(false);
        paused.set(false);
        if (task != null) {
            task.cancel(false);
        }
        if (scheduler != null) {
            scheduler.shutdownNow();
        }
        service.stopSimulation();
    }

    public boolean isRunning() { return running.get(); }
    public boolean isPaused() { return paused.get(); }
    public int getTotalStages() { return STAGES.size(); }
}
