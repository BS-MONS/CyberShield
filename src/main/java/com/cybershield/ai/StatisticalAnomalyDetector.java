package com.cybershield.ai;

import java.util.Arrays;
import java.util.List;

public class StatisticalAnomalyDetector implements AnomalyModel {

    private final double[] means = new double[FeatureExtractor.FEATURE_COUNT];
    private final double[] stdDevs = new double[FeatureExtractor.FEATURE_COUNT];
    private volatile double adaptiveZThreshold = 2.5;
    private volatile boolean trained = false;

    @Override
    public String getName() {
        return "Statistical Z-Score";
    }

    @Override
    public synchronized void train(List<LabeledEvent> trainingSet) {
        List<double[]> normalVectors = trainingSet.stream()
                .filter(le -> !le.anomalous())
                .map(le -> FeatureExtractor.extract(le.event(), null))
                .toList();

        if (normalVectors.isEmpty()) {
            return;
        }

        Arrays.fill(means, 0.0);
        for (double[] vec : normalVectors) {
            for (int j = 0; j < FeatureExtractor.FEATURE_COUNT; j++) {
                means[j] += vec[j];
            }
        }
        int n = normalVectors.size();
        for (int j = 0; j < FeatureExtractor.FEATURE_COUNT; j++) {
            means[j] /= n;
        }

        Arrays.fill(stdDevs, 0.0);
        for (double[] vec : normalVectors) {
            for (int j = 0; j < FeatureExtractor.FEATURE_COUNT; j++) {
                double diff = vec[j] - means[j];
                stdDevs[j] += diff * diff;
            }
        }
        for (int j = 0; j < FeatureExtractor.FEATURE_COUNT; j++) {
            stdDevs[j] = Math.max(0.05, Math.sqrt(stdDevs[j] / n));
        }

double avgZ = normalVectors.stream()
                .mapToDouble(this::computeRawZScore)
                .average()
                .orElse(1.0);
        this.adaptiveZThreshold = Math.max(1.8, Math.min(4.0, avgZ * 2.2));
        this.trained = true;
    }

    private double computeRawZScore(double[] features) {
        double sumSq = 0.0;
        for (int j = 0; j < FeatureExtractor.FEATURE_COUNT; j++) {
            double z = Math.abs(features[j] - means[j]) / stdDevs[j];
            sumSq += z * z;
        }
        return Math.sqrt(sumSq / FeatureExtractor.FEATURE_COUNT);
    }

    @Override
    public double predictAnomalyScore(double[] features) {
        if (!trained) {
            return 0.0;
        }
        double z = computeRawZScore(features);
        double ratio = z / adaptiveZThreshold;
        return Math.max(0.0, Math.min(100.0, ratio * 55.0));
    }

    public double getAdaptiveZThreshold() {
        return adaptiveZThreshold;
    }

    @Override
    public boolean isTrained() {
        return trained;
    }

    @Override
    public synchronized void reset() {
        Arrays.fill(means, 0.0);
        Arrays.fill(stdDevs, 1.0);
        adaptiveZThreshold = 2.5;
        trained = false;
    }
}
