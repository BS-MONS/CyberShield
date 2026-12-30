package com.cybershield.controller;

import com.cybershield.model.DashboardSnapshot;
import com.cybershield.model.EventType;
import com.cybershield.model.NetworkEvent;
import com.cybershield.service.CyberShieldService;
import javafx.beans.property.SimpleDoubleProperty;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.chart.BarChart;
import javafx.scene.chart.CategoryAxis;
import javafx.scene.chart.NumberAxis;
import javafx.scene.chart.XYChart;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;
import javafx.stage.FileChooser;

import java.io.File;
import java.io.IOException;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public class AnalyticsController implements DashboardPage {

    private final CyberShieldService service;
    private final VBox root;

    private final ObservableList<Map.Entry<String, Double>> topIpsData = FXCollections.observableArrayList();
    private final XYChart.Series<String, Number> categorySeries = new XYChart.Series<>();
    private final Label statsSummaryLabel = new Label("Partitioned Normal: 0 | Suspicious: 0 | Suspicious Volume: 0 KB");
    private final Label tagsSummaryLabel = new Label("Top Payload Tags (flatMap): -");

    public AnalyticsController(CyberShieldService service) {
        this.service = service;
        this.root = buildView();
    }

    @SuppressWarnings("unchecked")
    private VBox buildView() {
        VBox container = new VBox(16);
        container.setFillWidth(true);

        Label title = new Label("Analytics & Security Reports");
        title.getStyleClass().add("page-title");
        Label subtitle = new Label("Java Streams API aggregations: groupingBy, partitioningBy, flatMap, reduce, and ranked LinkedHashMap");
        subtitle.getStyleClass().add("page-subtitle");

        Button exportBtn = new Button("Export CSV Report");
        exportBtn.getStyleClass().add("btn-primary");
        exportBtn.setOnAction(e -> handleExportCsv());

        HBox topBar = new HBox(14, exportBtn, statsSummaryLabel);
        topBar.setAlignment(Pos.CENTER_LEFT);
        topBar.getStyleClass().add("card");

        TableView<Map.Entry<String, Double>> topIpTable = new TableView<>(topIpsData);
        topIpTable.setPrefWidth(360);
        topIpTable.setPrefHeight(290);

        TableColumn<Map.Entry<String, Double>, String> ipCol = new TableColumn<>("Suspicious Source IP");
        ipCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getKey()));
        ipCol.setPrefWidth(180);

        TableColumn<Map.Entry<String, Double>, Number> scoreCol = new TableColumn<>("Cumulative Risk");
        scoreCol.setCellValueFactory(c -> new SimpleDoubleProperty(c.getValue().getValue()));
        scoreCol.setPrefWidth(150);

        topIpTable.getColumns().addAll(ipCol, scoreCol);
        VBox ipCard = new VBox(10, sectionLabel("Most Suspicious IP Addresses"), topIpTable);
        ipCard.getStyleClass().add("card");

        CategoryAxis xAxis = new CategoryAxis();
        NumberAxis yAxis = new NumberAxis();
        yAxis.setLabel("Event Count");
        BarChart<String, Number> categoryChart = new BarChart<>(xAxis, yAxis);
        categoryChart.setAnimated(false);
        categoryChart.setLegendVisible(false);
        categoryChart.setPrefHeight(290);
        categoryChart.getData().add(categorySeries);

        VBox chartCard = new VBox(10, sectionLabel("Events Grouped by Category (groupingBy)"), categoryChart);
        chartCard.getStyleClass().add("card");
        HBox.setHgrow(chartCard, Priority.ALWAYS);

        HBox mainRow = new HBox(14, ipCard, chartCard);

        VBox tagsCard = new VBox(8, sectionLabel("Payload Indicator Analysis (flatMap + reduce)"), tagsSummaryLabel);
        tagsCard.getStyleClass().add("card");

        container.getChildren().addAll(new VBox(3, title, subtitle), topBar, mainRow, tagsCard);
        return container;
    }

    private void handleExportCsv() {
        FileChooser chooser = new FileChooser();
        chooser.setTitle("Save CyberShield CSV Report");
        chooser.setInitialFileName("cybershield-report.csv");
        chooser.getExtensionFilters().add(new FileChooser.ExtensionFilter("CSV Files", "*.csv"));
        File file = chooser.showSaveDialog(root.getScene().getWindow());
        if (file != null) {
            Path alertsPath = file.toPath();
            Path eventsPath = alertsPath.resolveSibling(file.getName().replace(".csv", "-events.csv"));
            try {
                service.exportCsvReport(eventsPath, alertsPath);
                Alert info = new Alert(Alert.AlertType.INFORMATION,
                        "Exported report to:\n" + alertsPath + "\n" + eventsPath);
                info.setHeaderText("CSV Export Successful");
                info.showAndWait();
            } catch (IOException ex) {
                Alert err = new Alert(Alert.AlertType.ERROR, "Failed to export CSV: " + ex.getMessage());
                err.showAndWait();
            }
        }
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
        LinkedHashMap<String, Double> topIps = service.getTopSuspiciousIps(10);
        topIpsData.setAll(topIps.entrySet());

        Map<EventType, Long> byCat = service.getEventsByCategory();
        categorySeries.getData().clear();
        for (Map.Entry<EventType, Long> entry : byCat.entrySet()) {
            categorySeries.getData().add(new XYChart.Data<>(entry.getKey().name(), entry.getValue()));
        }

        Map<Boolean, List<NetworkEvent>> partitioned = service.getPartitionedEvents();
        int normalCount = partitioned.getOrDefault(false, List.of()).size();
        int suspCount = partitioned.getOrDefault(true, List.of()).size();
        long suspKb = service.getSuspiciousBytesTransferred() / 1024L;
        statsSummaryLabel.setText(String.format(
                "Partitioned Normal: %,d  |  Suspicious: %,d  |  Suspicious Traffic Volume: %,d KB",
                normalCount, suspCount, suspKb
        ));

        LinkedHashMap<String, Long> topTags = service.getTopPayloadTags(6);
        StringBuilder tagsText = new StringBuilder("Top Payload Tags (flatMap): ");
        topTags.forEach((k, v) -> tagsText.append(k).append(" (").append(v).append(")   "));
        tagsSummaryLabel.setText(tagsText.toString());
    }
}
