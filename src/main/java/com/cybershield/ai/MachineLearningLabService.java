package com.cybershield.ai;

import com.cybershield.config.SecurityConfig;
import com.cybershield.model.EventType;
import com.cybershield.model.NetworkEvent;
import com.cybershield.util.IpGenerator;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ThreadLocalRandom;

public class MachineLearningLabService {

    private StatisticalAnomalyDetector statisticalModel = new StatisticalAnomalyDetector();
    private LogisticRegressionModel logisticModel = new LogisticRegressionModel();
    private NaiveBayesModel naiveBayesModel = new NaiveBayesModel();
    private volatile List<ModelEvaluationResult> lastEvaluations = List.of();
    private volatile String trainingStatus = "Untrained (Auto-bootstrapping ready)";

    public List<LabeledEvent> generateLabeledDataset(int size, SecurityConfig config) {
        List<LabeledEvent> dataset = new ArrayList<>(size);
        ThreadLocalRandom rnd = ThreadLocalRandom.current();
        int hosts = Math.max(1, config.getVirtualHostCount());

        for (int i = 0; i < size; i++) {
            boolean anomalous = rnd.nextDouble() < 0.30;
            String dst = IpGenerator.randomServerTargetIp();
            NetworkEvent ev;
            if (!anomalous) {
                EventType[] normalTypes = {EventType.HTTP_REQUEST, EventType.DNS_QUERY, EventType.AUTH_SUCCESS, EventType.DATA_TRANSFER};
                EventType type = normalTypes[rnd.nextInt(normalTypes.length)];
                int port = type == EventType.DNS_QUERY ? 53 : (type == EventType.AUTH_SUCCESS ? 22 : 443);
                long bytes = type == EventType.DATA_TRANSFER ? rnd.nextLong(2_000, 90_000) : rnd.nextLong(200, 12_000);
                ev = NetworkEvent.create(IpGenerator.randomInternalHostIp(i % hosts), dst, "HOST-" + (i % hosts),
                        port, type, bytes, List.of("tls", "internal"), "Normal labeled sample");
            } else {
                int roll = rnd.nextInt(4);
                ev = switch (roll) {
                    case 0 -> NetworkEvent.create(IpGenerator.randomSimulatedThreatIp(), dst, "EXT-0",
                            22, EventType.AUTH_FAILURE, rnd.nextLong(400, 1_500), List.of("ssh", "brute-force"), "Brute force sample");
                    case 1 -> NetworkEvent.create(IpGenerator.randomSimulatedThreatIp(), dst, "EXT-1",
                            100 + rnd.nextInt(2000), EventType.PORT_SCAN, rnd.nextLong(64, 512), List.of("syn-scan"), "Port scan sample");
                    case 2 -> NetworkEvent.create(IpGenerator.randomSimulatedThreatIp(), dst, "EXT-2",
                            443, EventType.DATA_TRANSFER, config.getAbnormalTrafficBytesThreshold() + rnd.nextLong(80_000, 900_000),
                            List.of("exfiltration"), "Data spike sample");
                    default -> NetworkEvent.create(IpGenerator.randomSimulatedThreatIp(), dst, "EXT-3",
                            3389, EventType.PRIVILEGE_ESCALATION, rnd.nextLong(1_000, 9_000), List.of("sudo-abuse"), "Priv esc sample");
                };
            }
            dataset.add(new LabeledEvent(ev, anomalous));
        }
        return dataset;
    }

    public synchronized List<ModelEvaluationResult> trainAndEvaluateAll(int trainSize, int testSize, SecurityConfig config) {
        trainingStatus = "Training in progress...";
        List<LabeledEvent> trainSet = generateLabeledDataset(trainSize, config);
        List<LabeledEvent> testSet = generateLabeledDataset(testSize, config);

        List<AnomalyModel> models = List.of(logisticModel, naiveBayesModel, statisticalModel);
        List<ModelEvaluationResult> results = new ArrayList<>();

        for (AnomalyModel model : models) {
            long start = System.nanoTime();
            model.train(trainSet);
            long end = System.nanoTime();
            double trainMs = (end - start) / 1_000_000.0;
            results.add(evaluateModel(model, testSet, trainMs));
        }

        this.lastEvaluations = List.copyOf(results);
        this.trainingStatus = String.format("Trained on %,d samples (Evaluated on %,d)", trainSize, testSize);
        return results;
    }

    public ModelEvaluationResult evaluateModel(AnomalyModel model, List<LabeledEvent> testSet, double trainingTimeMs) {
        int tp = 0, fp = 0, tn = 0, fn = 0;
        for (LabeledEvent sample : testSet) {
            double score = model.predictAnomalyScore(FeatureExtractor.extract(sample.event(), null));
            boolean predictedAnomalous = score >= 50.0;
            if (predictedAnomalous && sample.anomalous()) tp++;
            else if (predictedAnomalous) fp++;
            else if (!sample.anomalous()) tn++;
            else fn++;
        }

        int total = Math.max(1, testSet.size());
        double accuracy = (double) (tp + tn) / total;
        double precision = (tp + fp) > 0 ? (double) tp / (tp + fp) : 0.0;
        double recall = (tp + fn) > 0 ? (double) tp / (tp + fn) : 0.0;
        double f1 = (precision + recall) > 0 ? (2.0 * precision * recall) / (precision + recall) : 0.0;
        double fpr = (fp + tn) > 0 ? (double) fp / (fp + tn) : 0.0;
        double fnr = (fn + tp) > 0 ? (double) fn / (fn + tp) : 0.0;

        return new ModelEvaluationResult(
                model.getName(), testSet.size(), trainingTimeMs,
                tp, fp, tn, fn,
                accuracy, precision, recall, f1, fpr, fnr
        );
    }

    public synchronized void saveModels(Path path) throws IOException {
        ModelPersistenceManager.saveModels(path, List.of(logisticModel, naiveBayesModel, statisticalModel));
    }

    public synchronized void loadModels(Path path) throws IOException, ClassNotFoundException {
        List<AnomalyModel> loaded = ModelPersistenceManager.loadModels(path);
        for (AnomalyModel m : loaded) {
            if (m instanceof LogisticRegressionModel lr) this.logisticModel = lr;
            else if (m instanceof NaiveBayesModel nb) this.naiveBayesModel = nb;
            else if (m instanceof StatisticalAnomalyDetector stat) this.statisticalModel = stat;
        }
        this.trainingStatus = "Reloaded trained models from " + path.getFileName();
    }

    public synchronized void resetModels() {
        logisticModel.reset();
        naiveBayesModel.reset();
        statisticalModel.reset();
        lastEvaluations = List.of();
        trainingStatus = "Models reset (untrained)";
    }

    public StatisticalAnomalyDetector getStatisticalModel() {
        return statisticalModel;
    }

    public LogisticRegressionModel getLogisticModel() {
        return logisticModel;
    }

    public NaiveBayesModel getNaiveBayesModel() {
        return naiveBayesModel;
    }

    public List<ModelEvaluationResult> getLastEvaluations() {
        return lastEvaluations;
    }

    public String getTrainingStatus() {
        return trainingStatus;
    }
}
