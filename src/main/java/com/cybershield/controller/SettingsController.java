package com.cybershield.controller;

import com.cybershield.config.SecurityConfig;
import com.cybershield.model.DashboardSnapshot;
import com.cybershield.model.SimulationScenario;
import com.cybershield.service.CyberShieldService;
import javafx.geometry.Insets;
import javafx.scene.Node;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ButtonType;
import javafx.scene.control.CheckBox;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.Slider;
import javafx.scene.control.Spinner;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.VBox;

public class SettingsController implements DashboardPage {

    private final CyberShieldService service;
    private final Runnable onThemeToggle;
    private final VBox root;

    private ComboBox<SimulationScenario> scenarioCombo;
    private Spinner<Integer> hostSpinner;
    private Spinner<Integer> speedSpinner;
    private Slider suspiciousRatioSlider;
    private Spinner<Integer> poolSizeSpinner;
    private Spinner<Integer> failedAuthSpinner;
    private Spinner<Integer> portScanSpinner;
    private Spinner<Integer> autoBlockSpinner;
    private Spinner<Integer> windowSecSpinner;
    private Spinner<Integer> blockExpirationSpinner;
    private CheckBox notificationsCheck;
    private final Label statusLabel = new Label("");

    public SettingsController(CyberShieldService service, Runnable onThemeToggle) {
        this.service = service;
        this.onThemeToggle = onThemeToggle;
        this.root = buildView();
    }

    private VBox buildView() {
        SecurityConfig cfg = service.getConfig();

        VBox container = new VBox(16);
        container.setFillWidth(true);

        Label title = new Label("System & Security Settings");
        title.getStyleClass().add("page-title");
        Label subtitle = new Label("Configure simulation scenarios, concurrency pools, time-window correlation, and IP expiration");
        subtitle.getStyleClass().add("page-subtitle");

        GridPane grid = new GridPane();
        grid.setHgap(24);
        grid.setVgap(14);
        grid.setPadding(new Insets(8));

        scenarioCombo = new ComboBox<>();
        scenarioCombo.getItems().addAll(SimulationScenario.values());
        scenarioCombo.setValue(cfg.getSimulationScenario());

        hostSpinner = new Spinner<>(1, 32, cfg.getVirtualHostCount());
        speedSpinner = new Spinner<>(10, 5000, cfg.getSimulationSpeedMs(), 25);
        suspiciousRatioSlider = new Slider(0.05, 0.80, cfg.getSuspiciousTrafficRatio());
        suspiciousRatioSlider.setShowTickLabels(true);
        suspiciousRatioSlider.setShowTickMarks(true);

        poolSizeSpinner = new Spinner<>(1, 32, cfg.getWorkerPoolSize());
        failedAuthSpinner = new Spinner<>(2, 30, cfg.getFailedAuthThreshold());
        portScanSpinner = new Spinner<>(2, 30, cfg.getPortScanThreshold());
        autoBlockSpinner = new Spinner<>(50, 100, cfg.getAutoBlockRiskThreshold(), 5);
        windowSecSpinner = new Spinner<>(5, 300, cfg.getTimeWindowSeconds(), 5);
        blockExpirationSpinner = new Spinner<>(0, 600, cfg.getAutoBlockExpirationSeconds(), 15);
        notificationsCheck = new CheckBox("Enable Real-Time Toast Notifications");
        notificationsCheck.setSelected(cfg.isNotificationsEnabled());

        grid.add(label("Simulation Scenario:"), 0, 0);
        grid.add(scenarioCombo, 1, 0);
        grid.add(label("Virtual Computers (Producers):"), 0, 1);
        grid.add(hostSpinner, 1, 1);
        grid.add(label("Simulation Interval (ms):"), 0, 2);
        grid.add(speedSpinner, 1, 2);
        grid.add(label("Suspicious Traffic Ratio:"), 0, 3);
        grid.add(suspiciousRatioSlider, 1, 3);
        grid.add(label("Consumer Worker Pool Size:"), 0, 4);
        grid.add(poolSizeSpinner, 1, 4);

        grid.add(label("Failed Auth Threshold:"), 2, 0);
        grid.add(failedAuthSpinner, 3, 0);
        grid.add(label("Port Scan Threshold:"), 2, 1);
        grid.add(portScanSpinner, 3, 1);
        grid.add(label("Auto-Block Risk Threshold:"), 2, 2);
        grid.add(autoBlockSpinner, 3, 2);
        grid.add(label("Correlation Window (sec):"), 2, 3);
        grid.add(windowSecSpinner, 3, 3);
        grid.add(label("Auto-Block TTL (sec, 0=perm):"), 2, 4);
        grid.add(blockExpirationSpinner, 3, 4);
        grid.add(notificationsCheck, 0, 5, 2, 1);

        Button applyBtn = new Button("Apply Configuration");
        applyBtn.getStyleClass().add("btn-primary");
        applyBtn.setOnAction(e -> applySettings());

        Button themeBtn = new Button("Toggle Dark / Light Theme");
        themeBtn.getStyleClass().add("btn-secondary");
        themeBtn.setOnAction(e -> {
            if (onThemeToggle != null) {
                onThemeToggle.run();
            }
        });

        Button resetBtn = new Button("Reset Defaults");
        resetBtn.getStyleClass().add("btn-secondary");
        resetBtn.setOnAction(e -> {
            cfg.resetDefaults();
            syncFromConfig();
            statusLabel.setText("Defaults restored.");
        });

        Button clearDbBtn = new Button("Clear SQLite Database & Reset Telemetry");
        clearDbBtn.getStyleClass().add("btn-danger");
        clearDbBtn.setOnAction(e -> {
            Alert confirm = new Alert(Alert.AlertType.CONFIRMATION,
                    "Clear all persisted events, alerts, and blocked IPs from SQLite?",
                    ButtonType.YES, ButtonType.NO);
            confirm.showAndWait().ifPresent(resp -> {
                if (resp == ButtonType.YES) {
                    service.clearDatabaseAndReset();
                    statusLabel.setText("Database and in-memory telemetry cleared.");
                }
            });
        });

        HBox actions = new HBox(12, applyBtn, themeBtn, resetBtn, clearDbBtn, statusLabel);
        VBox card = new VBox(16, grid, actions);
        card.getStyleClass().add("card");

        container.getChildren().addAll(new VBox(3, title, subtitle), card);
        return container;
    }

    private void applySettings() {
        SecurityConfig cfg = service.getConfig();
        cfg.setSimulationScenario(scenarioCombo.getValue());
        cfg.setFailedAuthThreshold(failedAuthSpinner.getValue());
        cfg.setPortScanThreshold(portScanSpinner.getValue());
        cfg.setAutoBlockRiskThreshold(autoBlockSpinner.getValue());
        cfg.setTimeWindowSeconds(windowSecSpinner.getValue());
        cfg.setAutoBlockExpirationSeconds(blockExpirationSpinner.getValue());
        cfg.setNotificationsEnabled(notificationsCheck.isSelected());

        service.applySimulationConfig(
                hostSpinner.getValue(),
                speedSpinner.getValue(),
                suspiciousRatioSlider.getValue()
        );
        if (poolSizeSpinner.getValue() != cfg.getWorkerPoolSize()) {
            service.applyWorkerPoolSize(poolSizeSpinner.getValue());
        }
        statusLabel.setText("Configuration applied successfully.");
        statusLabel.setStyle("-fx-text-fill: #10b981; -fx-font-weight: bold;");
    }

    private void syncFromConfig() {
        SecurityConfig cfg = service.getConfig();
        scenarioCombo.setValue(cfg.getSimulationScenario());
        hostSpinner.getValueFactory().setValue(cfg.getVirtualHostCount());
        speedSpinner.getValueFactory().setValue(cfg.getSimulationSpeedMs());
        suspiciousRatioSlider.setValue(cfg.getSuspiciousTrafficRatio());
        poolSizeSpinner.getValueFactory().setValue(cfg.getWorkerPoolSize());
        failedAuthSpinner.getValueFactory().setValue(cfg.getFailedAuthThreshold());
        portScanSpinner.getValueFactory().setValue(cfg.getPortScanThreshold());
        autoBlockSpinner.getValueFactory().setValue(cfg.getAutoBlockRiskThreshold());
        windowSecSpinner.getValueFactory().setValue(cfg.getTimeWindowSeconds());
        blockExpirationSpinner.getValueFactory().setValue(cfg.getAutoBlockExpirationSeconds());
        notificationsCheck.setSelected(cfg.isNotificationsEnabled());
    }

    private Label label(String text) {
        Label l = new Label(text);
        l.setStyle("-fx-font-weight: bold;");
        return l;
    }

    @Override
    public Node getView() {
        return root;
    }

    @Override
    public void refresh(DashboardSnapshot snapshot) {
        scenarioCombo.setValue(service.getSimulationScenario());
    }
}
