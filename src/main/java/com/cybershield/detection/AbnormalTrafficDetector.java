package com.cybershield.detection;

import com.cybershield.config.SecurityConfig;
import com.cybershield.model.NetworkEvent;

public class AbnormalTrafficDetector implements ThreatDetector {

    @Override
    public DetectionResult evaluate(NetworkEvent event, IpActivityState ipState, SecurityConfig config) {
        long threshold = config.getAbnormalTrafficBytesThreshold();
        long bytes = event.getBytesTransferred();

        if (bytes >= threshold * 2) {
            return new DetectionResult(
                    true,
                    88,
                    "Critical Data Exfiltration",
                    String.format("Massive traffic spike: %,d bytes (threshold=%,d)", bytes, threshold)
            );
        } else if (bytes >= threshold) {
            return new DetectionResult(
                    true,
                    65,
                    "Abnormal Traffic Volume",
                    String.format("High bandwidth transfer: %,d bytes (threshold=%,d)", bytes, threshold)
            );
        }
        return DetectionResult.none();
    }
}
