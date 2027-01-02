package com.cybershield.detection;

import com.cybershield.config.SecurityConfig;
import com.cybershield.model.NetworkEvent;

/**
 * Single-abstract-method Strategy interface for threat detection.
 * Annotated @FunctionalInterface (course: JAVA- Lambda.pdf & OCP/DIP from JAVA- Chap1.pdf)
 * so rules can be supplied as concrete classes, anonymous classes, or lambda expressions.
 */
@FunctionalInterface
public interface ThreatDetector {
    DetectionResult evaluate(NetworkEvent event, IpActivityState ipState, SecurityConfig config);
}
