package com.cybershield.detection;

import com.cybershield.config.SecurityConfig;
import com.cybershield.exceptions.ThreatValidationException;
import com.cybershield.model.NetworkEvent;

/**
 * Abstract base detector applying OOP & SOLID (course: JAVA- Chap1.pdf & Exception.pdf):
 * - Abstract class (cannot be instantiated directly)
 * - Protected state & constructor chaining (super)
 * - Template method pattern (OCP, LSP, SRP)
 * - Final helper method (cannot be overridden by subclasses)
 */
public abstract class AbstractThreatDetector implements ThreatDetector {

    protected final String detectorName;
    protected final int baseRiskWeight;

    protected AbstractThreatDetector(String detectorName, int baseRiskWeight) {
        if (detectorName == null || detectorName.isBlank()) {
            throw new ThreatValidationException("Detector name must not be blank");
        }
        this.detectorName = detectorName;
        this.baseRiskWeight = clampRisk(baseRiskWeight);
    }

    public final String getDetectorName() {
        return detectorName;
    }

    public final int getBaseRiskWeight() {
        return baseRiskWeight;
    }

    /**
     * Final utility method shared by all subclasses — overriding is forbidden (Exception.pdf p.39).
     */
    protected final int clampRisk(int score) {
        return Math.max(0, Math.min(100, score));
    }

    /**
     * Method intended for overriding in concrete subclasses (polymorphism).
     */
    public String describe() {
        return detectorName + " (weight=" + baseRiskWeight + ")";
    }

    @Override
    public final DetectionResult evaluate(NetworkEvent event, IpActivityState ipState, SecurityConfig config) {
        if (event == null || ipState == null || config == null) {
            return DetectionResult.none();
        }
        DetectionResult raw = analyze(event, ipState, config);
        if (raw == null) {
            return DetectionResult.none();
        }
        return new DetectionResult(
                raw.triggered(),
                clampRisk(raw.riskContribution()),
                raw.threatType(),
                raw.description()
        );
    }

    protected abstract DetectionResult analyze(NetworkEvent event, IpActivityState ipState, SecurityConfig config);
}
