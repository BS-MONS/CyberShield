package com.cybershield.detection;

import com.cybershield.config.SecurityConfig;
import com.cybershield.model.NetworkEvent;

public interface ThreatDetector {
    DetectionResult evaluate(NetworkEvent event, IpActivityState ipState, SecurityConfig config);
}
