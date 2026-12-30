package com.cybershield.controller;

import com.cybershield.model.DashboardSnapshot;
import com.cybershield.service.CyberShieldService;
import com.cybershield.service.PresentationModeService;
import javafx.application.Platform;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ProgressBar;
import javafx.scene.layout.HBox;
import javafx.scene.layout.VBox;

public class PresentationModeController implements DashboardPage {

    private final CyberShieldService service;
    private final PresentationModeService demoService;
    private final VBox root;

    private final Label stageTitleLabel = new Label("Ready to start automated demonstration");
    private final Label narrativeLabel = new Label("Click 'Start Demo' to walk through normal traffic, synthetic attacks, AI detection, Streams, Maps, and automated response.");
    private final ProgressBar stageProgress = new ProgressBar(0.0);
    private final Label liveStatsLabel = new Label("Events: 0 | Threats: 0 | Blocked IPs: 0 | Threads: 0 | Speed: 0.0 ev/s");

    public PresentationModeController(CyberShieldService service) {
        this.service = service;
        this.demoService = new PresentationModeService(service);
        this.demoService.setOnStageChanged(stage -> Platform.runLater(() -> {
            stageTitleLabel.setText(stage.title());
            narrativeLabel.setText(stage.narrative());
            stageProgress.setProgress((double) stage.index() / demoService.getTotalStages());
        }));
        this.root = buildView();
    }

    private VBox buildView() {
        VBox container = new VBox(18);
        container.setFillWidth(true);

        Label title = new Label("Engineering Presentation Mode");
        title.getStyleClass().add("page-title");
        Label subtitle = new Label("Automated multi-stage demonstration of Java Streams, Maps, Threads, and Hybrid AI Detection");
        subtitle.getStyleClass().add("page-subtitle");

        Button startBtn = new Button("Start Demo");
        startBtn.getStyleClass().add("btn-success");
        startBtn.setOnAction(e -> demoService.start());

        Button pauseBtn = new Button("Pause");
        pauseBtn.getStyleClass().add("btn-warning");
        pauseBtn.setOnAction(e -> demoService.pause());

        Button resumeBtn = new Button("Resume");
        resumeBtn.getStyleClass().add("btn-primary");
        resumeBtn.setOnAction(e -> demoService.resume());

        Button restartBtn = new Button("Restart");
        restartBtn.getStyleClass().add("btn-secondary");
        restartBtn.setOnAction(e -> demoService.restart());

        Button skipBtn = new Button("Skip Stage >>");
        skipBtn.getStyleClass().add("btn-secondary");
        skipBtn.setOnAction(e -> demoService.skipStage());

        Button stopBtn = new Button("Stop");
        stopBtn.getStyleClass().add("btn-danger");
        stopBtn.setOnAction(e -> {
            demoService.stop();
            stageTitleLabel.setText("Demonstration stopped.");
            stageProgress.setProgress(0.0);
        });

        HBox controls = new HBox(12, startBtn, pauseBtn, resumeBtn, restartBtn, skipBtn, stopBtn);
        controls.setAlignment(Pos.CENTER_LEFT);
        controls.getStyleClass().add("card");

        stageTitleLabel.getStyleClass().addAll("kpi-value", "kpi-cyan");
        stageTitleLabel.setStyle("-fx-font-size: 20px;");
        narrativeLabel.setWrapText(true);
        narrativeLabel.setStyle("-fx-font-size: 14px;");
        stageProgress.setPrefWidth(650);
        stageProgress.setPrefHeight(18);

        VBox stageCard = new VBox(12, stageTitleLabel, stageProgress, narrativeLabel, liveStatsLabel);
        stageCard.getStyleClass().add("card");

        container.getChildren().addAll(new VBox(3, title, subtitle), controls, stageCard);
        return container;
    }

    @Override
    public Node getView() {
        return root;
    }

    @Override
    public void refresh(DashboardSnapshot snapshot) {
        liveStatsLabel.setText(String.format(
                "Live Telemetry -> Events: %,d | Threats: %,d | Blocked IPs: %d | Active Threads: %d | Speed: %.1f ev/s",
                snapshot.totalEvents(), snapshot.detectedThreats(), snapshot.blockedIpCount(),
                snapshot.activeThreads(), snapshot.eventsPerSecond()
        ));
    }
}
