package com.cybershield.config;

import java.util.List;

public final class VersionInfo {

    public static final String APP_NAME = "CyberShield Enterprise SOC";
    public static final String VERSION = "1.0.0";
    public static final String RELEASE_DATE = "2026-12-29";
    public static final String COPYRIGHT = "Copyright (c) 2026 CyberShield Project — Engineering Release";
    public static final boolean REMOTE_UPDATE_ENABLED = false;

    private VersionInfo() {
    }

    public static List<String> getReleaseHistory() {
        return List.of(
                "v1.0.0 (2026-12-29) — Production Release: Branding, Splash Screen, Onboarding Wizard (FR/EN), Portable & Installer builds, Crash Recovery.",
                "v0.5.0 (Phase 5) — Security hardening, JaCoCo coverage, SQLite indexes/backup/retention, Stress Lab (up to 5M), System Health.",
                "v0.4.0 (Phase 4) — Enterprise SOC UI, Network Topology (Zoom/Pan/Drag), Global Threat Map, Incident Workspace, PDFBox Reports, Presentation Mode.",
                "v0.3.0 (Phase 3) — Hybrid Rule + Statistical + ML Engine, Behavioral Profiling, Incident Correlation, Analytical Assistant.",
                "v0.2.0 (Phase 2) — Simulation Scenarios, Performance Lab, IP Block Expiration, Dark/Light Themes.",
                "v0.1.0 (Phase 1) — Core Producer-Consumer Engine, Streams, ConcurrentHashMap, SQLite."
        );
    }

    public static String checkUpdatesOffline() {
        if (!REMOTE_UPDATE_ENABLED) {
            return "CyberShield v" + VERSION + " — Remote update checking is disabled (offline academic release).";
        }
        return "Up to date.";
    }
}
