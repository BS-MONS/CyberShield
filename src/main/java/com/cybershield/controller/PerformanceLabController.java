package com.cybershield.controller;

import com.cybershield.model.DashboardSnapshot;
import com.cybershield.model.LabBenchmarkReport;
import com.cybershield.model.LabBenchmarkReport.BenchmarkEntry;
import com.cybershield.service.CyberShieldService;
import javafx.application.Platform;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.chart.BarChart;
import javafx.scene.chart.CategoryAxis;
import javafx.scene.chart.NumberAxis;
import javafx.scene.chart.XYChart;
import javafx.scene.control.Button;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;

public class PerformanceLabController implements DashboardPage {

    private final CyberShieldService service;
    private final VBox root;

    private final ComboBox<Integer> sizeSelector = new ComboBox<>();
    private final Label statusLabel = new Label("Select dataset size and run repeatable benchmark.");
    private final ObservableList<BenchmarkEntry> tableData = FXCollections.observableArrayList();
    private final XYChart.Series<String, Number> timeSeries = new XYChart.Series<>();

    public PerformanceLabController(CyberShieldService service) {
        this.service = service;
        this.root = buildView();
    }

    @SuppressWarnings("unchecked")
    private VBox buildView() {
        VBox container = new VBox(16);
        container.setFillWidth(true);

        Label title = new Label("Performance Laboratory");
        title.getStyleClass().add("page-title");
        Label subtitle = new Label("Repeatable benchmarks: Loops vs Sequential/Parallel Streams vs Multithreading vs HashMap/ConcurrentHashMap");
        subtitle.getStyleClass().add("page-subtitle");

        sizeSelector.getItems().addAll(1_000, 10_000, 100_000, 1_000_000);
        sizeSelector.getSelectionModel().select(Integer.valueOf(10_000));

        Button runBtn = new Button("Run Full Benchmark");
        runBtn.getStyleClass().add("btn-primary");
        runBtn.setOnAction(e -> {
            int size = sizeSelector.getValue();
            runBtn.setDisable(true);
            statusLabel.setText(String.format("Running repeatable benchmark on %,d synthetic events...", size));
            service.runPerformanceLabAsync(size).whenComplete((report, ex) -> Platform.runLater(() -> {
                runBtn.setDisable(false);
                if (ex != null) {
                    statusLabel.setText("Benchmark error: " + ex.getMessage());
                } else {
                    displayReport(report);
                }
            }));
        });

        HBox controls = new HBox(12, new Label("Dataset Size:"), sizeSelector, runBtn, statusLabel);
        controls.setAlignment(Pos.CENTER_LEFT);
        controls.getStyleClass().add("card");

        TableView<BenchmarkEntry> table = new TableView<>(tableData);
        table.setPrefHeight(220);

        TableColumn<BenchmarkEntry, String> nameCol = new TableColumn<>("Strategy");
        nameCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().strategyName()));
        nameCol.setPrefWidth(220);

        TableColumn<BenchmarkEntry, String> timeCol = new TableColumn<>("Time (ms)");
        timeCol.setCellValueFactory(c -> new SimpleStringProperty(String.format("%.2f", c.getValue().executionTimeMs())));
        timeCol.setPrefWidth(110);

        TableColumn<BenchmarkEntry, String> tpCol = new TableColumn<>("Throughput (ev/s)");
        tpCol.setCellValueFactory(c -> new SimpleStringProperty(String.format("%,.0f", c.getValue().throughputEventsPerSec())));
        tpCol.setPrefWidth(150);

        TableColumn<BenchmarkEntry, String> memCol = new TableColumn<>("Memory Delta (MB)");
        memCol.setCellValueFactory(c -> new SimpleStringProperty(String.format("%.2f", c.getValue().memoryDeltaMb())));
        memCol.setPrefWidth(140);

        TableColumn<BenchmarkEntry, String> impCol = new TableColumn<>("vs Baseline (%)");
        impCol.setCellValueFactory(c -> new SimpleStringProperty(String.format("%+.1f%%", c.getValue().improvementPercentVsBaseline())));
        impCol.setPrefWidth(120);

        TableColumn<BenchmarkEntry, String> matchCol = new TableColumn<>("Result Count");
        matchCol.setCellValueFactory(c -> new SimpleStringProperty(String.format("%,d", c.getValue().matchedCount())));
        matchCol.setPrefWidth(120);

        table.getColumns().addAll(nameCol, timeCol, tpCol, memCol, impCol, matchCol);

        CategoryAxis xAxis = new CategoryAxis();
        NumberAxis yAxis = new NumberAxis();
        yAxis.setLabel("Execution Time (ms)");
        BarChart<String, Number> chart = new BarChart<>(xAxis, yAxis);
        chart.setAnimated(false);
        chart.setLegendVisible(false);
        chart.setPrefHeight(230);
        chart.getData().add(timeSeries);
        VBox.setVgrow(chart, Priority.ALWAYS);

        VBox chartCard = new VBox(8, chart);
        chartCard.getStyleClass().add("card");

        container.getChildren().addAll(new VBox(3, title, subtitle), controls, table, chartCard);
        return container;
    }

    private void displayReport(LabBenchmarkReport report) {
        statusLabel.setText(String.format("Completed benchmark on %,d synthetic events.", report.eventCount()));
        tableData.setAll(report.entries());
        timeSeries.getData().clear();
        for (BenchmarkEntry e : report.entries()) {
            timeSeries.getData().add(new XYChart.Data<>(e.strategyName(), e.executionTimeMs()));
        }
    }

    @Override
    public Node getView() {
        return root;
    }

    @Override
    public void refresh(DashboardSnapshot snapshot) {
        
    }
}
