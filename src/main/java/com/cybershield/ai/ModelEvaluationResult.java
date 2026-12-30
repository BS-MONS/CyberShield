package com.cybershield.ai;

public record ModelEvaluationResult(
        String modelName,
        int datasetSize,
        double trainingTimeMs,
        int truePositives,
        int falsePositives,
        int trueNegatives,
        int falseNegatives,
        double accuracy,
        double precision,
        double recall,
        double f1Score,
        double falsePositiveRate,
        double falseNegativeRate
) {
}
