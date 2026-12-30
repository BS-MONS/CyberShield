package com.cybershield.model;

public enum SimulationScenario {
    NORMAL_ACTIVITY("Normal Network Activity", "Routine HTTP, DNS, and successful auth traffic (minimal noise)"),
    BRUTE_FORCE_AUTH("Repeated Authentication Failures", "Simulated SSH/RDP brute-force credential stuffing bursts"),
    ABNORMAL_TRAFFIC("Abnormal Traffic Volumes", "High-bandwidth outbound data exfiltration spikes"),
    SUSPICIOUS_ACCESS("Suspicious Access Patterns", "Sequential port scans, firewall probes, and privilege escalation"),
    MULTI_VECTOR_THREATS("Multiple Simultaneous Threats", "Coordinated multi-vector attacks across virtual hosts"),
    HIGH_LOAD_STRESS("High-Load Stress Testing", "Maximum-rate synthetic event generation across all nodes");

    private final String displayName;
    private final String description;

    SimulationScenario(String displayName, String description) {
        this.displayName = displayName;
        this.description = description;
    }

    public String getDisplayName() {
        return displayName;
    }

    public String getDescription() {
        return description;
    }

    @Override
    public String toString() {
        return displayName;
    }
}
