package com.cybershield.detection;

import com.cybershield.config.SecurityConfig;
import com.cybershield.model.EventType;
import com.cybershield.model.NetworkEvent;

public class UnusualAccessDetector implements ThreatDetector {

    @Override
    public DetectionResult evaluate(NetworkEvent event, IpActivityState ipState, SecurityConfig config) {
        EventType type = event.getEventType();

        if (type == EventType.PRIVILEGE_ESCALATION) {
            return new DetectionResult(
                    true,
                    92,
                    "Privilege Escalation Attempt",
                    "Unauthorized root/admin elevation detected on port " + event.getPort()
            );
        }

        if (type == EventType.PORT_SCAN) {
            int distinctPorts = ipState.getDistinctPortCount();
            int threshold = config.getPortScanThreshold();
            if (distinctPorts >= threshold) {
                int score = Math.min(90, 62 + (distinctPorts - threshold) * 5);
                return new DetectionResult(
                        true,
                        score,
                        "Port Scan Reconnaissance",
                        String.format("Sequential probing across %d distinct ports (threshold=%d)", distinctPorts, threshold)
                );
            }
            return new DetectionResult(true, 45, "Suspicious Port Probe", "Targeted probe on port " + event.getPort());
        }

        if (type == EventType.FIREWALL_PROBE) {
            return new DetectionResult(
                    true,
                    58,
                    "Firewall Perimeter Probe",
                    "Blocked perimeter probe detected on port " + event.getPort()
            );
        }

        if (event.getPayloadTags().contains("malformed-packet") || event.getPayloadTags().contains("sql-injection")) {
            return new DetectionResult(
                    true,
                    78,
                    "Malicious Payload Signature",
                    "Signature match in payload tags: " + event.getPayloadTags()
            );
        }

        return DetectionResult.none();
    }
}
