package com.cybershield.model;

public enum SimulationState {
    STOPPED("Stopped"),
    RUNNING("Running"),
    PAUSED("Paused");

    private final String displayName;

    SimulationState(String displayName) {
        this.displayName = displayName;
    }

    public String getDisplayName() {
        return displayName;
    }

    @Override
    public String toString() {
        return displayName;
    }
}
