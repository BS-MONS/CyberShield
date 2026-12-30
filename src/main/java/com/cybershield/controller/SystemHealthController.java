package com.cybershield.controller;

import com.cybershield.model.DashboardSnapshot;
import com.cybershield.model.SystemHealthSnapshot;
import com.cybershield.service.CyberShieldService;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ListView;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;

import java.nio.file.Path;

public class SystemHealthController implements DashboardPage {

    private final CyberShieldService service;
    private final VBox root;

    private final Label jvmUptimeLabel = new Label("-");
    private final Label cpuHeapLabel = new Label("-");
    private final Label gcLabel = new Label("-");
    private final Label threadsDeadlockLabel = new Label("-");
    private final Label dbHealthLabel = new Label("-");
    private final Label queueDropLabel = new Label("-");
    private final Label bottleneckLabel = new Label("-");
    private final ObservableList<String> errorItems = FXCollections.observableArrayList();

    public SystemHealthController(CyberShieldService service) {
        this.service = service;
        this.root = buildView();
    }

    private VBox buildView() {
        VBox container = new VBox(16);
        container.setFillWidth(true);

        Label title = new Label("System Health & Diagnostics");
        title.getStyleClass().add("page-title");
        Label subtitle = new Label("Live JVM, GC, ThreadMXBean deadlock detection, SQLite maintenance, and error history");
        subtitle.getStyleClass().add("page-subtitle");

        GridPane grid = new GridPane();
        grid.setHgap(24);
        grid.setVgap(10);
        grid.setPadding(new Insets(6));

        grid.add(muted("JVM & Uptime:"), 0, 0);
        grid.add(jvmUptimeLabel, 1, 0);
        grid.add(muted("CPU & Heap:"), 2, 0);
        grid.add(cpuHeapLabel, 3, 0);
        grid.add(muted("Garbage Collection:"), 0, 1);
        grid.add(gcLabel, 1, 1);
        grid.add(muted("Threads & Deadlocks:"), 2, 1);
        grid.add(threadsDeadlockLabel, 3, 1);
        grid.add(muted("SQLite Health & Size:"), 0, 2);
        grid.add(dbHealthLabel, 1, 2);
        grid.add(muted("Queue & Dropped Events:"), 2, 2);
        grid.add(queueDropLabel, 3, 2);
        grid.add(muted("Bottleneck Analysis:"), 0, 3);
        grid.add(bottleneckLabel, 1, 3, 3, 1);

        VBox diagCard = new VBox(10, grid);
        diagCard.getStyleClass().add("card");

        Button backupBtn = new Button("Backup SQLite DB");
        backupBtn.getStyleClass().add("btn-primary");
        backupBtn.setOnAction(e -> {
            try {
                Path p = Path.of("cybershield-backup.db");
                service.backupDatabase(p);
                new Alert(Alert.AlertType.INFORMATION, "Database backed up to:\n" + p.toAbsolutePath()).showAndWait();
            } catch (Exception ex) {
                new Alert(Alert.AlertType.ERROR, "Backup failed: " + ex.getMessage()).showAndWait();
            }
        });

        Button restoreBtn = new Button("Restore Backup DB");
        restoreBtn.getStyleClass().add("btn-warning");
        restoreBtn.setOnAction(e -> {
            try {
                service.restoreDatabase(Path.of("cybershield-backup.db"));
                new Alert(Alert.AlertType.INFORMATION, "Database restored from cybershield-backup.db").showAndWait();
            } catch (Exception ex) {
                new Alert(Alert.AlertType.ERROR, "Restore failed: " + ex.getMessage()).showAndWait();
            }
        });

        Button retentionBtn = new Button("Run Retention Purge (Max 10k rows)");
        retentionBtn.getStyleClass().add("btn-secondary");
        retentionBtn.setOnAction(e -> {
            int purged = service.applyRetentionPolicy(24, 10_000);
            new Alert(Alert.AlertType.INFORMATION, "Retention purge removed " + purged + " old event rows.").showAndWait();
        });

        HBox dbControls = new HBox(12, backupBtn, restoreBtn, retentionBtn);
        dbControls.setAlignment(Pos.CENTER_LEFT);
        dbControls.getStyleClass().add("card");

        ListView<String> errorList = new ListView<>(errorItems);
        errorList.setPrefHeight(220);
        VBox.setVgrow(errorList, Priority.ALWAYS);
        VBox errorCard = new VBox(8, new Label("Error & Recovery History"), errorList);
        errorCard.getStyleClass().add("card");

        container.getChildren().addAll(new VBox(3, title, subtitle), diagCard, dbControls, errorCard);
        return container;
    }

    private Label muted(String t) {
        Label l = new Label(t);
        l.setStyle("-fx-text-fill: #94a3b8; -fx-font-weight: bold;");
        return l;
    }

    @Override
    public Node getView() {
        return root;
    }

    @Override
    public void refresh(DashboardSnapshot snapshot) {
        SystemHealthSnapshot h = service.captureSystemHealth();
        jvmUptimeLabel.setText("Java " + h.jvmVersion() + " | Uptime: " + h.uptimeSeconds() + "s");
        cpuHeapLabel.setText(String.format("%.1f%% | %d / %d MB", h.cpuLoadPercent(), h.heapUsedMb(), h.heapMaxMb()));
        gcLabel.setText(String.format("Collections: %d | Time: %d ms", h.gcCollectionCount(), h.gcCollectionTimeMs()));
        threadsDeadlockLabel.setText(String.format("Live: %d (Peak: %d) | Deadlocks: %d",
                h.liveThreadCount(), h.peakThreadCount(), h.deadlockedThreadCount()));
        dbHealthLabel.setText((h.databaseHealthy() ? "HEALTHY" : "UNHEALTHY") + " (" + h.databaseSizeKb() + " KB)");
        queueDropLabel.setText(String.format("%d / %d | Dropped: %d | Errors: %d",
                h.queueSize(), h.queueCapacity(), h.droppedEvents(), h.totalErrors()));
        bottleneckLabel.setText(h.bottleneckHint());
        errorItems.setAll(service.getErrorTracker().getRecentErrorsSnapshot());
    }
}
