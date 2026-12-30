package com.cybershield.controller;

import com.cybershield.model.BenchmarkResult;
import com.cybershield.model.DashboardSnapshot;
import com.cybershield.model.SystemMetricsSnapshot;
import com.cybershield.model.ThreadMetrics;
import com.cybershield.service.CyberShieldService;
import javafx.application.Platform;
import javafx.beans.property.SimpleBooleanProperty;
import javafx.beans.property.SimpleIntegerProperty;
import javafx.beans.property.SimpleLongProperty;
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
import javafx.scene.control.Label;
import javafx.scene.control.TableCell;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;

public class ThreadMonitorController implements DashboardPage {

    private final CyberShieldService service;
    private final VBox root;
    private final ObservableList<ThreadMetrics> threadData = FXCollections.observableArrayList();

    private final Label activeThreadsVal = new Label("0");
    private final Label queueSizeVal = new Label("0 / 15000");
    private final Label semaphoreVal = new Label("16 / 16");
    private final Label cpuLatencyVal = new Label("0.0% / 0 us");

    private final Label benchmarkSummaryLabel = new Label("Click 'Run Benchmark' to compare sequential vs parallel Stream on 10,000+ events.");
    private final BarChart<String, Number> benchmarkChart;
    private final XYChart.Series<String, Number> benchmarkSeries = new XYChart.Series<>();

    public ThreadMonitorController(CyberShieldService service) {
        this.service = service;
        CategoryAxis xAxis = new CategoryAxis();
        NumberAxis yAxis = new NumberAxis();
        yAxis.setLabel("Execution Time (ms)");
        this.benchmarkChart = new BarChart<>(xAxis, yAxis);
        this.root = buildView();
    }

    @SuppressWarnings("unchecked")
    private VBox buildView() {
        VBox container = new VBox(16);
        container.setFillWidth(true);

        Label title = new Label("Concurrency & Thread Monitor");
        title.getStyleClass().add("page-title");
        Label subtitle = new Label("Live Thread.State inspection, Semaphore gatekeeper, CPU/Latency telemetry, and Stream benchmark");
        subtitle.getStyleClass().add("page-subtitle");

        HBox kpiRow = new HBox(14,
                kpiCard("CYBERSHIELD THREADS", activeThreadsVal, "kpi-green"),
                kpiCard("QUEUE SIZE", queueSizeVal, "kpi-cyan"),
                kpiCard("SEMAPHORE PERMITS", semaphoreVal, "kpi-orange"),
                kpiCard("CPU / AVG LATENCY", cpuLatencyVal, "kpi-green")
        );
        for (Node n : kpiRow.getChildren()) {
            HBox.setHgrow(n, Priority.ALWAYS);
        }

        TableView<ThreadMetrics> table = new TableView<>(threadData);
        table.setPrefHeight(240);

        TableColumn<ThreadMetrics, Number> idCol = new TableColumn<>("ID");
        idCol.setCellValueFactory(c -> new SimpleLongProperty(c.getValue().threadId()));
        idCol.setPrefWidth(60);

        TableColumn<ThreadMetrics, String> nameCol = new TableColumn<>("Thread Name");
        nameCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().threadName()));
        nameCol.setPrefWidth(220);

        TableColumn<ThreadMetrics, String> roleCol = new TableColumn<>("Role");
        roleCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().role()));
        roleCol.setPrefWidth(180);

        TableColumn<ThreadMetrics, String> stateCol = new TableColumn<>("State");
        stateCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().state().name()));
        stateCol.setPrefWidth(130);
        stateCol.setCellFactory(col -> new TableCell<>() {
            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                if (empty || item == null) {
                    setText(null);
                    setStyle("");
                } else {
                    setText(item);
                    switch (item) {
                        case "RUNNABLE" -> setStyle("-fx-text-fill: #10b981; -fx-font-weight: bold;");
                        case "TIMED_WAITING", "WAITING" -> setStyle("-fx-text-fill: #f59e0b; -fx-font-weight: bold;");
                        case "BLOCKED", "TERMINATED" -> setStyle("-fx-text-fill: #ef4444; -fx-font-weight: bold;");
                        default -> setStyle("");
                    }
                }
            }
        });

        TableColumn<ThreadMetrics, Boolean> daemonCol = new TableColumn<>("Daemon");
        daemonCol.setCellValueFactory(c -> new SimpleBooleanProperty(c.getValue().daemon()));
        daemonCol.setPrefWidth(80);

        TableColumn<ThreadMetrics, Number> prioCol = new TableColumn<>("Priority");
        prioCol.setCellValueFactory(c -> new SimpleIntegerProperty(c.getValue().priority()));
        prioCol.setPrefWidth(80);

        table.getColumns().addAll(idCol, nameCol, roleCol, stateCol, daemonCol, prioCol);

        Button runBenchmarkBtn = new Button("Run Stream Benchmark (10,000+ Events)");
        runBenchmarkBtn.getStyleClass().add("btn-primary");
        runBenchmarkBtn.setOnAction(e -> {
            runBenchmarkBtn.setDisable(true);
            benchmarkSummaryLabel.setText("Running repeatable sequential vs parallel Stream benchmark...");
            service.runStreamBenchmarkAsync(10_000).whenComplete((res, ex) -> Platform.runLater(() -> {
                runBenchmarkBtn.setDisable(false);
                if (ex != null) {
                    benchmarkSummaryLabel.setText("Benchmark error: " + ex.getMessage());
                } else {
                    displayBenchmarkResult(res);
                }
            }));
        });

        benchmarkChart.setAnimated(false);
        benchmarkChart.setLegendVisible(false);
        benchmarkChart.setPrefHeight(190);
        benchmarkSeries.setName("Time (ms)");
        benchmarkChart.getData().add(benchmarkSeries);

        HBox benchHeader = new HBox(14, runBenchmarkBtn, benchmarkSummaryLabel);
        benchHeader.setAlignment(Pos.CENTER_LEFT);

        VBox benchCard = new VBox(10, sectionLabel("Sequential vs Parallel Stream Performance"), benchHeader, benchmarkChart);
        benchCard.getStyleClass().add("card");

        container.getChildren().addAll(new VBox(3, title, subtitle), kpiRow, table, benchCard);
        return container;
    }

    private void displayBenchmarkResult(BenchmarkResult res) {
        benchmarkSummaryLabel.setText(String.format(
                "Events: %,d | Sequential: %.2f ms | Parallel: %.2f ms | Speedup: %.2fx (Matches: %d)",
                res.eventCount(), res.sequentialTimeMs(), res.parallelTimeMs(),
                res.speedupFactor(), res.parallelSuspiciousCount()
        ));
        benchmarkSeries.getData().clear();
        benchmarkSeries.getData().add(new XYChart.Data<>("Sequential Stream", res.sequentialTimeMs()));
        benchmarkSeries.getData().add(new XYChart.Data<>("Parallel Stream", res.parallelTimeMs()));
    }

    private VBox kpiCard(String title, Label valueLabel, String colorClass) {
        Label titleLbl = new Label(title);
        titleLbl.getStyleClass().add("kpi-title");
        valueLabel.getStyleClass().addAll("kpi-value", colorClass);
        VBox card = new VBox(6, titleLbl, valueLabel);
        card.getStyleClass().add("card");
        return card;
    }

    private Label sectionLabel(String text) {
        Label l = new Label(text);
        l.getStyleClass().add("section-title");
        return l;
    }

    @Override
    public Node getView() {
        return root;
    }

    @Override
    public void refresh(DashboardSnapshot snapshot) {
        var gk = service.getPerimeterGatekeeper();
        SystemMetricsSnapshot sys = service.captureSystemMetrics();
        activeThreadsVal.setText(String.valueOf(snapshot.activeThreads()));
        queueSizeVal.setText(snapshot.queueSize() + " / " + snapshot.queueCapacity());
        semaphoreVal.setText(gk.getAvailablePermits() + " / " + gk.getMaxPermits());
        cpuLatencyVal.setText(String.format("%.1f%% / %.0f us", sys.cpuLoadPercent(), sys.avgProcessingLatencyMicros()));
        threadData.setAll(service.getThreadMetrics());
    }
}
