package com.cybershield.ai;

import java.util.Arrays;
import java.util.List;

public class LogisticRegressionModel implements AnomalyModel {

    private final double[] weights = new double[FeatureExtractor.FEATURE_COUNT];
    private double bias = 0.0;
    private volatile boolean trained = false;

    @Override
    public String getName() {
        return "Logistic Regression (ML)";
    }

    @Override
    public synchronized void train(List<LabeledEvent> trainingSet) {
        if (trainingSet == null || trainingSet.isEmpty()) {
            return;
        }
        Arrays.fill(weights, 0.0);
        bias = 0.0;

        List<double[]> xList = trainingSet.stream()
                .map(le -> FeatureExtractor.extract(le.event(), null))
                .toList();
        double[] yArr = trainingSet.stream()
                .mapToDouble(le -> le.anomalous() ? 1.0 : 0.0)
                .toArray();

        int n = xList.size();
        double lr = 0.35;
        double l2 = 0.001;
        int epochs = 180;

        for (int epoch = 0; epoch < epochs; epoch++) {
            double[] gradW = new double[FeatureExtractor.FEATURE_COUNT];
            double gradB = 0.0;

            for (int i = 0; i < n; i++) {
                double[] x = xList.get(i);
                double pred = sigmoid(dot(weights, x) + bias);
                double err = pred - yArr[i];
                for (int j = 0; j < FeatureExtractor.FEATURE_COUNT; j++) {
                    gradW[j] += err * x[j];
                }
                gradB += err;
            }

            for (int j = 0; j < FeatureExtractor.FEATURE_COUNT; j++) {
                weights[j] -= lr * ((gradW[j] / n) + l2 * weights[j]);
            }
            bias -= lr * (gradB / n);
        }
        trained = true;
    }

    @Override
    public double predictAnomalyScore(double[] features) {
        if (!trained) {
            return 0.0;
        }
        double prob = sigmoid(dot(weights, features) + bias);
        return Math.max(0.0, Math.min(100.0, prob * 100.0));
    }

    private double dot(double[] w, double[] x) {
        double sum = 0.0;
        for (int i = 0; i < w.length; i++) {
            sum += w[i] * x[i];
        }
        return sum;
    }

    private double sigmoid(double z) {
        if (z > 20) return 1.0;
        if (z < -20) return 0.0;
        return 1.0 / (1.0 + Math.exp(-z));
    }

    @Override
    public boolean isTrained() {
        return trained;
    }

    @Override
    public synchronized void reset() {
        Arrays.fill(weights, 0.0);
        bias = 0.0;
        trained = false;
    }
}
