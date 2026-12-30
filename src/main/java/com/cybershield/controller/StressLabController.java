package com.cybershield.controller;

import com.cybershield.analytics.MapsBenchmarkService.MapBenchmarkEntry;
import com.cybershield.analytics.StressTestService.StressTestResult;
import com.cybershield.model.DashboardSnapshot;
import com.cybershield.service.CyberShieldService;
import javafx.application.Platform;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.ProgressBar;
import javafx.scene.control.Spinner;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;

import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicBoolean;

public class StressLabController implements DashboardPage {

    private final CyberShieldService service;
    private final VBox root;

    private final ComboBox<Integer> eventCountBox = new ComboBox<>();
    private final Spinner<Integer> producersSpinner = new Spinner<>(1, 16, 4);
    private final Spinner<Integer> consumersSpinner = new Spinner<>(1, 16, 4);
    private final Spinner<Integer> devicesSpinner = new Spinner<>(1, 64, 12);
    private final ProgressBar progressBar = new ProgressBar(0.0);
    private final Label stressResultLabel = new Label("Configure stress parameters and click 'Start Stress Test'.");
    private final AtomicBoolean cancelFlag = new AtomicBoolean(false);

    private final ObservableList<MapBenchmarkEntry> mapData = FXCollections.observableArrayList();

    public StressLabController(CyberShieldService service) {
        this.service = service;
        this.root = buildView();
    }

    @SuppressWarnings("unchecked")
    private VBox buildView() {
        VBox container = new VBox(16);
        container.setFillWidth(true);

        Label title = new Label("Stress Testing & Maps Optimisation Lab");
        title.getStyleClass().add("page-title");
        Label subtitle = new Label("High-load producer-consumer stress testing (1k–5M events) and Java Map performance comparison");
        subtitle.getStyleClass().add("page-subtitle");

        eventCountBox.getItems().addAll(1_000, 10_000, 100_000, 1_000_000, 5_000_000);
        eventCountBox.setValue(10_000);

        Button startBtn = new Button("Start Stress Test");
        startBtn.getStyleClass().add("btn-primary");
        Button cancelBtn = new Button("Cancel");
        cancelBtn.getStyleClass().add("btn-danger");
        cancelBtn.setDisable(true);

        startBtn.setOnAction(e -> {
            cancelFlag.set(false);
            startBtn.setDisable(true);
            cancelBtn.setDisable(false);
            progressBar.setProgress(0.0);
            int target = eventCountBox.getValue();
            int prod = producersSpinner.getValue();
            int cons = consumersSpinner.getValue();
            int dev = devicesSpinner.getValue();
            stressResultLabel.setText(String.format("Running stress test on %,d events...", target));

            CompletableFuture.supplyAsync(() -> service.getStressTestService().runStressTest(
                    target, prod, cons, dev, 0, service.getConfig(), cancelFlag,
                    p -> Platform.runLater(() -> progressBar.setProgress(p))
            )).whenComplete((res, ex) -> Platform.runLater(() -> {
                startBtn.setDisable(false);
                cancelBtn.setDisable(true);
                if (ex != null) {
                    stressResultLabel.setText("Stress test error: " + ex.getMessage());
                } else {
                    showStressResult(res);
                }
            }));
        });

        cancelBtn.setOnAction(e -> cancelFlag.set(true));

        HBox row1 = new HBox(10,
                new Label("Events:"), eventCountBox,
                new Label("Producers:"), producersSpinner,
                new Label("Consumers:"), consumersSpinner,
                new Label("Devices:"), devicesSpinner);
        row1.setAlignment(Pos.CENTER_LEFT);

        progressBar.setPrefWidth(360);
        HBox row2 = new HBox(12, startBtn, cancelBtn, progressBar);
        row2.setAlignment(Pos.CENTER_LEFT);

        VBox stressCard = new VBox(10, row1, row2, stressResultLabel);
        stressCard.getStyleClass().add("card");

Button mapBenchBtn = new Button("Run Maps Comparison (50,000 ops)");
        mapBenchBtn.getStyleClass().add("btn-success");
        mapBenchBtn.setOnAction(e -> {
            mapBenchBtn.setDisable(true);
            CompletableFuture.supplyAsync(() -> service.getMapsBenchmarkService().runMapComparison(50_000))
                    .whenComplete((entries, ex) -> Platform.runLater(() -> {
                        mapBenchBtn.setDisable(false);
                        if (entries != null) mapData.setAll(entries);
                    }));
        });

        TableView<MapBenchmarkEntry> mapTable = new TableView<>(mapData);
        mapTable.setPrefHeight(220);
        VBox.setVgrow(mapTable, Priority.ALWAYS);

        TableColumn<MapBenchmarkEntry, String> mName = new TableColumn<>("Map Implementation");
        mName.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().mapType()));
        mName.setPrefWidth(210);
        TableColumn<MapBenchmarkEntry, String> mIns = new TableColumn<>("Insert (ms)");
        mIns.setCellValueFactory(c -> new SimpleStringProperty(String.format("%.2f", c.getValue().insertMs())));
        mIns.setPrefWidth(95);
        TableColumn<MapBenchmarkEntry, String> mGet = new TableColumn<>("Lookup (ms)");
        mGet.setCellValueFactory(c -> new SimpleStringProperty(String.format("%.2f", c.getValue().lookupMs())));
        mGet.setPrefWidth(95);
        TableColumn<MapBenchmarkEntry, String> mConc = new TableColumn<>("4-Thread Merge (ms)");
        mConc.setCellValueFactory(c -> new SimpleStringProperty(String.format("%.2f", c.getValue().concurrentAccessMs())));
        mConc.setPrefWidth(145);
        TableColumn<MapBenchmarkEntry, String> mUse = new TableColumn<>("CyberShield Role");
        mUse.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().recommendedUseCase()));
        mUse.setPrefWidth(300);

        mapTable.getColumns().addAll(mName, mIns, mGet, mConc, mUse);
        VBox mapCard = new VBox(10, mapBenchBtn, mapTable);
        mapCard.getStyleClass().add("card");

        container.getChildren().addAll(new VBox(3, title, subtitle), stressCard, mapCard);
        return container;
    }

    private void showStressResult(StressTestResult r) {
        stressResultLabel.setText(String.format(
                "%s | Processed: %,d / %,d | Dropped: %d | Threats: %,d | Time: %.1f ms | Throughput: %,.0f ev/s | Avg Latency: %.1f us | CPU: %.1f%% | Heap: %d MB",
                r.cancelled() ? "CANCELLED" : "COMPLETED",
                r.processedEvents(), r.targetEvents(), r.droppedEvents(), r.suspiciousDetected(),
                r.elapsedMs(), r.throughputEventsPerSec(), r.avgLatencyMicros(), r.cpuLoadPercent(), r.heapUsedMb()
        ));
    }

    @Override
    public Node getView() {
        return root;
    }

    @Override
    public void refresh(DashboardSnapshot snapshot) {
        
    }
}
