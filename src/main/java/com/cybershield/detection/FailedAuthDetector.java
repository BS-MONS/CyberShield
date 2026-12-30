package com.cybershield.detection;

import com.cybershield.config.SecurityConfig;
import com.cybershield.model.EventType;
import com.cybershield.model.NetworkEvent;

public class FailedAuthDetector implements ThreatDetector {

    @Override
    public DetectionResult evaluate(NetworkEvent event, IpActivityState ipState, SecurityConfig config) {
        if (event.getEventType() != EventType.AUTH_FAILURE) {
            return DetectionResult.none();
        }
        int recentFailures = ipState.getRecentFailedAuthCount();
        int threshold = config.getFailedAuthThreshold();

        if (recentFailures >= threshold) {
            int excess = recentFailures - threshold;
            int score = Math.min(95, 55 + excess * 8);
            return new DetectionResult(
                    true,
                    score,
                    "Brute-Force Authentication",
                    String.format("Repeated failed logins (%d attempts in 30s, threshold=%d)", recentFailures, threshold)
            );
        }
        
        return new DetectionResult(false, 20, "Auth Failure", "Single failed login attempt");
    }
}
