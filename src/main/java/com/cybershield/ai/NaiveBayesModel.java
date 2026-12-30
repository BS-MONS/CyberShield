package com.cybershield.ai;

import java.util.Arrays;
import java.util.List;

public class NaiveBayesModel implements AnomalyModel {

    private final double[] normalMean = new double[FeatureExtractor.FEATURE_COUNT];
    private final double[] normalVar = new double[FeatureExtractor.FEATURE_COUNT];
    private final double[] anomMean = new double[FeatureExtractor.FEATURE_COUNT];
    private final double[] anomVar = new double[FeatureExtractor.FEATURE_COUNT];
    private double priorAnom = 0.25;
    private volatile boolean trained = false;

    @Override
    public String getName() {
        return "Gaussian Naive Bayes (ML)";
    }

    @Override
    public synchronized void train(List<LabeledEvent> trainingSet) {
        List<double[]> normals = trainingSet.stream()
                .filter(le -> !le.anomalous())
                .map(le -> FeatureExtractor.extract(le.event(), null))
                .toList();
        List<double[]> anoms = trainingSet.stream()
                .filter(LabeledEvent::anomalous)
                .map(le -> FeatureExtractor.extract(le.event(), null))
                .toList();

        if (normals.isEmpty() || anoms.isEmpty()) {
            return;
        }

        priorAnom = (double) anoms.size() / trainingSet.size();
        fitGaussian(normals, normalMean, normalVar);
        fitGaussian(anoms, anomMean, anomVar);
        trained = true;
    }

    private void fitGaussian(List<double[]> vectors, double[] mean, double[] var) {
        Arrays.fill(mean, 0.0);
        for (double[] v : vectors) {
            for (int j = 0; j < FeatureExtractor.FEATURE_COUNT; j++) {
                mean[j] += v[j];
            }
        }
        int n = vectors.size();
        for (int j = 0; j < FeatureExtractor.FEATURE_COUNT; j++) {
            mean[j] /= n;
        }
        Arrays.fill(var, 0.0);
        for (double[] v : vectors) {
            for (int j = 0; j < FeatureExtractor.FEATURE_COUNT; j++) {
                double d = v[j] - mean[j];
                var[j] += d * d;
            }
        }
        for (int j = 0; j < FeatureExtractor.FEATURE_COUNT; j++) {
            var[j] = Math.max(0.01, var[j] / n);
        }
    }

    @Override
    public double predictAnomalyScore(double[] features) {
        if (!trained) {
            return 0.0;
        }
        double logPostAnom = Math.log(Math.max(1e-6, priorAnom));
        double logPostNorm = Math.log(Math.max(1e-6, 1.0 - priorAnom));

        for (int j = 0; j < FeatureExtractor.FEATURE_COUNT; j++) {
            logPostAnom += logGaussian(features[j], anomMean[j], anomVar[j]);
            logPostNorm += logGaussian(features[j], normalMean[j], normalVar[j]);
        }
        double diff = logPostAnom - logPostNorm;
        double prob = 1.0 / (1.0 + Math.exp(-Math.max(-20, Math.min(20, diff))));
        return Math.max(0.0, Math.min(100.0, prob * 100.0));
    }

    private double logGaussian(double x, double mean, double var) {
        double diff = x - mean;
        return -0.5 * Math.log(2 * Math.PI * var) - (diff * diff) / (2 * var);
    }

    @Override
    public boolean isTrained() {
        return trained;
    }

    @Override
    public synchronized void reset() {
        Arrays.fill(normalMean, 0.0);
        Arrays.fill(normalVar, 1.0);
        Arrays.fill(anomMean, 0.0);
        Arrays.fill(anomVar, 1.0);
        trained = false;
    }
}
