package com.cybershield.simulation;

import com.cybershield.concurrency.BoundedEventQueue;
import com.cybershield.concurrency.PerimeterGatekeeper;
import com.cybershield.config.SecurityConfig;
import com.cybershield.model.EventType;
import com.cybershield.model.NetworkEvent;
import com.cybershield.model.SimulationScenario;
import com.cybershield.util.IpGenerator;

import java.util.List;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import java.util.function.Predicate;

public class VirtualHostTask implements Runnable {

    private final int hostIndex;
    private final String hostName;
    private final String hostIp;
    private final BoundedEventQueue eventQueue;
    private final PerimeterGatekeeper gatekeeper;
    private final SecurityConfig config;
    private final BooleanSupplier runningCheck;
    private final BooleanSupplier pausedCheck;
    private final Object pauseMonitor;
    private final Predicate<String> isIpBlocked;

    public VirtualHostTask(
            int hostIndex,
            BoundedEventQueue eventQueue,
            PerimeterGatekeeper gatekeeper,
            SecurityConfig config,
            BooleanSupplier runningCheck,
            BooleanSupplier pausedCheck,
            Object pauseMonitor,
            Predicate<String> isIpBlocked) {
        this.hostIndex = hostIndex;
        this.hostName = "WKSTN-" + String.format("%02d", hostIndex + 1);
        this.hostIp = IpGenerator.randomInternalHostIp(hostIndex);
        this.eventQueue = eventQueue;
        this.gatekeeper = gatekeeper;
        this.config = config;
        this.runningCheck = runningCheck;
        this.pausedCheck = pausedCheck;
        this.pauseMonitor = pauseMonitor;
        this.isIpBlocked = isIpBlocked;
    }

    @Override
    public void run() {
        while (runningCheck.getAsBoolean() && !Thread.currentThread().isInterrupted()) {
            try {
                synchronized (pauseMonitor) {
                    while (pausedCheck.getAsBoolean() && runningCheck.getAsBoolean()) {
                        pauseMonitor.wait(250);
                    }
                }
                if (!runningCheck.getAsBoolean()) {
                    break;
                }

                NetworkEvent event = generateEvent(hostIndex, hostName, hostIp, config);
                if (!isIpBlocked.test(event.getSourceIp()) && gatekeeper.tryConnect()) {
                    try {
                        eventQueue.offer(event, 50, TimeUnit.MILLISECONDS);
                    } finally {
                        gatekeeper.disconnect();
                    }
                }

                int delay = config.getSimulationScenario() == SimulationScenario.HIGH_LOAD_STRESS
                        ? 10
                        : config.getSimulationSpeedMs();
                Thread.sleep(Math.max(5, delay));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
    }

    public static NetworkEvent generateEvent(int hostIndex, String hostName, String hostIp, SecurityConfig config) {
        ThreadLocalRandom rnd = ThreadLocalRandom.current();
        SimulationScenario scenario = config.getSimulationScenario();

        double suspiciousChance = config.getSuspiciousTrafficRatio();
        if (scenario == SimulationScenario.NORMAL_ACTIVITY) {
            suspiciousChance = 0.02;
        } else if (scenario != SimulationScenario.HIGH_LOAD_STRESS) {
            suspiciousChance = Math.max(0.40, suspiciousChance);
        }

        String destIp = IpGenerator.randomServerTargetIp();
        if (rnd.nextDouble() >= suspiciousChance) {
            return generateNormalEvent(hostName, hostIp, destIp, rnd);
        }
        return generateSuspiciousEvent(hostIndex, hostName, destIp, scenario, config, rnd);
    }

    private static NetworkEvent generateNormalEvent(
            String hostName, String hostIp, String destIp, ThreadLocalRandom rnd) {
        EventType[] normalTypes = {
                EventType.HTTP_REQUEST, EventType.DNS_QUERY, EventType.AUTH_SUCCESS, EventType.DATA_TRANSFER
        };
        EventType type = normalTypes[rnd.nextInt(normalTypes.length)];
        int port = (type == EventType.DNS_QUERY) ? 53 : (type == EventType.AUTH_SUCCESS ? 22 : 443);
        long bytes = (type == EventType.DATA_TRANSFER)
                ? rnd.nextLong(2_048, 120_000)
                : rnd.nextLong(256, 16_384);
        return NetworkEvent.create(
                hostIp, destIp, hostName, port, type, bytes,
                List.of("tls", "internal", type.name().toLowerCase()),
                "Routine host traffic");
    }

    private static NetworkEvent generateSuspiciousEvent(
            int hostIndex, String hostName, String destIp,
            SimulationScenario scenario, SecurityConfig config, ThreadLocalRandom rnd) {
        String attackerIp = "172.16." + (1 + (hostIndex % 3)) + "." + (50 + rnd.nextInt(6));
        int roll = switch (scenario) {
            case BRUTE_FORCE_AUTH -> 10;
            case ABNORMAL_TRAFFIC -> 70;
            case SUSPICIOUS_ACCESS -> rnd.nextBoolean() ? 50 : 95;
            default -> rnd.nextInt(100);
        };

        if (roll < 40) {
            return NetworkEvent.create(attackerIp, destIp, hostName, 22, EventType.AUTH_FAILURE,
                    rnd.nextLong(400, 1_500), List.of("ssh", "auth-fail", "brute-force"),
                    "Repeated SSH login failure");
        } else if (roll < 65) {
            int port = 20 + rnd.nextInt(1000);
            return NetworkEvent.create(attackerIp, destIp, hostName, port, EventType.PORT_SCAN,
                    rnd.nextLong(64, 512), List.of("syn-scan", "recon", "unusual-port"),
                    "Sequential TCP SYN probe on port " + port);
        } else if (roll < 82) {
            long spike = config.getAbnormalTrafficBytesThreshold() + rnd.nextLong(50_000, 900_000);
            return NetworkEvent.create(attackerIp, destIp, hostName, 443, EventType.DATA_TRANSFER,
                    spike, List.of("high-volume", "exfiltration", "outbound-spike"),
                    "Anomalous outbound payload transfer");
        } else if (roll < 92) {
            return NetworkEvent.create(attackerIp, destIp, hostName, 443, EventType.FIREWALL_PROBE,
                    rnd.nextLong(512, 4_096), List.of("malformed-packet", "probe", "perimeter"),
                    "Malformed packet probing perimeter firewall");
        } else {
            return NetworkEvent.create(attackerIp, destIp, hostName, 3389, EventType.PRIVILEGE_ESCALATION,
                    rnd.nextLong(1_024, 8_192), List.of("sudo-abuse", "sql-injection", "critical-vector"),
                    "Attempted privilege escalation on bastion host");
        }
    }
}
