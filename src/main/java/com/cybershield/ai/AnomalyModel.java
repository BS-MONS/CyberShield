package com.cybershield.ai;

import java.io.Serializable;
import java.util.List;

public interface AnomalyModel extends Serializable {
    String getName();
    void train(List<LabeledEvent> trainingSet);
    double predictAnomalyScore(double[] features); 
    boolean isTrained();
    void reset();
}
