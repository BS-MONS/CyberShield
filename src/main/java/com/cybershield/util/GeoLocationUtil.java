package com.cybershield.util;

import java.util.List;

public final class GeoLocationUtil {

    public record GeoPoint(String countryCode, String countryName, double normX, double normY) {
    }

private static final GeoPoint HQ_DATACENTER = new GeoPoint("MA", "Morocco (HQ Datacenter)", 0.48, 0.34);
    private static final List<GeoPoint> SIMULATED_ORIGINS = List.of(
            new GeoPoint("US", "United States (Sim)", 0.21, 0.30),
            new GeoPoint("BR", "Brazil (Sim)", 0.32, 0.62),
            new GeoPoint("GB", "United Kingdom (Sim)", 0.48, 0.22),
            new GeoPoint("DE", "Germany (Sim)", 0.52, 0.24),
            new GeoPoint("RU", "Russia (Sim)", 0.68, 0.20),
            new GeoPoint("CN", "China (Sim)", 0.77, 0.34),
            new GeoPoint("JP", "Japan (Sim)", 0.86, 0.33),
            new GeoPoint("IN", "India (Sim)", 0.70, 0.42)
    );

    private GeoLocationUtil() {
    }

    public static GeoPoint resolveIp(String ip) {
        if (ip == null) {
            return HQ_DATACENTER;
        }
        if (ip.startsWith("10.0.") || ip.startsWith("192.168.")) {
            return HQ_DATACENTER;
        }
        int hash = Math.abs(ip.hashCode());
        return SIMULATED_ORIGINS.get(hash % SIMULATED_ORIGINS.size());
    }

    public static GeoPoint getDatacenterLocation() {
        return HQ_DATACENTER;
    }

    public static List<GeoPoint> getAllSimulatedRegions() {
        return SIMULATED_ORIGINS;
    }
}
