package com.cybershield.ai;

import com.cybershield.model.EventType;
import com.cybershield.model.NetworkEvent;

import java.time.ZoneOffset;
import java.util.List;

public final class FeatureExtractor {

    public static final int FEATURE_COUNT = 9;

    private FeatureExtractor() {
    }

    public static double[] extract(NetworkEvent event, DeviceBehavioralProfile profile) {
        double bytesLog = Math.min(1.0, Math.log1p(event.getBytesTransferred()) / 15.0);
        double portNorm = Math.min(1.0, event.getPort() / 65535.0);
        double isAuthFail = event.getEventType() == EventType.AUTH_FAILURE ? 1.0 : 0.0;
        double isPortScan = event.getEventType() == EventType.PORT_SCAN ? 1.0 : 0.0;
        double isPrivEsc = event.getEventType() == EventType.PRIVILEGE_ESCALATION ? 1.0 : 0.0;
        double isFwProbe = event.getEventType() == EventType.FIREWALL_PROBE ? 1.0 : 0.0;

        double hourNorm = event.getTimestamp().atZone(ZoneOffset.UTC).getHour() / 23.0;
        double freqNorm = profile != null ? Math.min(1.0, profile.getTotalConnections() / 100.0) : 0.1;
        double volumeDev = profile != null ? Math.min(1.0, profile.computeVolumeDeviation(event.getBytesTransferred()) / 5.0) : 0.0;

        return new double[]{
                bytesLog,
                portNorm,
                isAuthFail,
                isPortScan,
                isPrivEsc,
                isFwProbe,
                hourNorm,
                freqNorm,
                volumeDev
        };
    }

    public static List<double[]> extractBatch(List<NetworkEvent> events) {
        return events.stream()
                .map(e -> extract(e, null))
                .toList();
    }
}
