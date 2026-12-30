package com.cybershield.ai;

import com.cybershield.model.ThreatSeverity;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;

public class AutomatedResponseEngine {

    private final List<String> responseLog = Collections.synchronizedList(new ArrayList<>());

    public String recommendAction(ThreatSeverity severity, String threatType, boolean isIsolated) {
        return switch (severity) {
            case CRITICAL -> "Auto-block source IP, isolate simulated device for 45s, and escalate incident.";
            case HIGH -> isIsolated
                    ? "Maintain temporary device isolation and capture full packet telemetry."
                    : "Block source IP, enable high-sensitivity monitoring, and audit authentication logs.";
            case MEDIUM -> "Enable high-sensitivity monitoring on device and monitor sliding-window frequency.";
            case LOW -> "Log event for baseline learning; no containment required.";
        };
    }

    public void executeAutomatedResponse(
            String sourceIp,
            ThreatSeverity severity,
            String threatType,
            DeviceBehavioralProfile profile,
            Runnable blockIpAction) {
        if (severity == ThreatSeverity.CRITICAL) {
            blockIpAction.run();
            if (profile != null) {
                profile.isolateForSeconds(45);
                profile.setHighSensitivity(true);
            }
            recordLog("CRITICAL containment: Blocked " + sourceIp + " & isolated device for 45s (" + threatType + ")");
        } else if (severity == ThreatSeverity.HIGH) {
            blockIpAction.run();
            if (profile != null) {
                profile.setHighSensitivity(true);
            }
            recordLog("HIGH containment: Blocked " + sourceIp + " & raised sensitivity (" + threatType + ")");
        } else if (severity == ThreatSeverity.MEDIUM && profile != null) {
            profile.setHighSensitivity(true);
        }
    }

    public int restoreExpiredDevices(ConcurrentHashMap<String, DeviceBehavioralProfile> profiles) {
        int restored = 0;
        for (DeviceBehavioralProfile profile : profiles.values()) {
            if (profile.getIsolatedUntil() != null && !profile.isIsolated()) {
                profile.restore();
                restored++;
                recordLog("Auto-restored simulated device " + profile.getHostName() + " (" + profile.getIpAddress() + ")");
            }
        }
        return restored;
    }

    private void recordLog(String entry) {
        responseLog.add(0, entry);
        if (responseLog.size() > 200) {
            responseLog.remove(responseLog.size() - 1);
        }
    }

    public List<String> getResponseLogSnapshot() {
        synchronized (responseLog) {
            return new ArrayList<>(responseLog);
        }
    }

    public void clear() {
        responseLog.clear();
    }
}
