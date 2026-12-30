package com.cybershield.controller;

import com.cybershield.model.DashboardSnapshot;
import javafx.scene.Node;

public interface DashboardPage {
    Node getView();
    void refresh(DashboardSnapshot snapshot);
}
