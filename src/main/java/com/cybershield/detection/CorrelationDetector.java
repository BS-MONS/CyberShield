package com.cybershield.detection;

import com.cybershield.config.SecurityConfig;
import com.cybershield.model.EventType;
import com.cybershield.model.NetworkEvent;

import java.util.Set;

public class CorrelationDetector implements ThreatDetector {

    @Override
    public DetectionResult evaluate(NetworkEvent event, IpActivityState ipState, SecurityConfig config) {
        int suspiciousInWindow = ipState.getWindowSuspiciousEventCount();
        int threshold = config.getCorrelationThreshold();
        int windowSec = config.getTimeWindowSeconds();
        Set<EventType> vectors = ipState.getWindowSuspiciousVectors();

        if (suspiciousInWindow >= threshold && vectors.size() >= 2) {
            int score = Math.min(98, 70 + (suspiciousInWindow - threshold) * 5 + vectors.size() * 4);
            return new DetectionResult(
                    true,
                    score,
                    "Multi-Vector Coordinated Attack",
                    String.format("Correlated %d suspicious events from %s across %d vectors %s within %ds window",
                            suspiciousInWindow, event.getSourceIp(), vectors.size(), vectors, windowSec)
            );
        }

        if (suspiciousInWindow >= threshold * 2) {
            int score = Math.min(92, 65 + (suspiciousInWindow - threshold));
            return new DetectionResult(
                    true,
                    score,
                    "Sustained Threat Burst",
                    String.format("Sustained %d suspicious events from %s within %ds window",
                            suspiciousInWindow, event.getSourceIp(), windowSec)
            );
        }

        return DetectionResult.none();
    }
}
