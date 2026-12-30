package com.cybershield.util;

import java.util.List;
import java.util.concurrent.ThreadLocalRandom;

public final class IpGenerator {

    private static final List<String> SERVER_TARGETS = List.of(
            "10.0.10.10", 
            "10.0.10.20", 
            "10.0.10.30", 
            "10.0.10.40", 
            "10.0.10.50"  
    );

    private IpGenerator() {
    }

    public static String randomInternalHostIp(int hostIndex) {
        int subnet = 1 + (hostIndex % 4);
        int octet = 10 + (hostIndex % 200);
        return "192.168." + subnet + "." + octet;
    }

    public static String randomSimulatedThreatIp() {
        ThreadLocalRandom rnd = ThreadLocalRandom.current();
        return "172.16." + rnd.nextInt(1, 25) + "." + rnd.nextInt(10, 240);
    }

    public static String randomServerTargetIp() {
        ThreadLocalRandom rnd = ThreadLocalRandom.current();
        return SERVER_TARGETS.get(rnd.nextInt(SERVER_TARGETS.size()));
    }
}
