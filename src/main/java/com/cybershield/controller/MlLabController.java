package com.cybershield.controller;

import com.cybershield.ai.ModelEvaluationResult;
import com.cybershield.model.DashboardSnapshot;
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

import java.nio.file.Path;
import java.util.List;

public class MlLabController implements DashboardPage {

    private static final Path MODEL_FILE = Path.of("cybershield-models.ser");

    private final CyberShieldService service;
    private final VBox root;

    private final ComboBox<Integer> trainSizeBox = new ComboBox<>();
    private final Label statusLabel = new Label("Ready to train and evaluate ML models.");
    private final ObservableList<ModelEvaluationResult> evalData = FXCollections.observableArrayList();
    private final BarChart<String, Number> metricsChart;

    public MlLabController(CyberShieldService service) {
        this.service = service;
        CategoryAxis xAxis = new CategoryAxis();
        NumberAxis yAxis = new NumberAxis(0, 100, 10);
        yAxis.setLabel("Score (%)");
        this.metricsChart = new BarChart<>(xAxis, yAxis);
        this.root = buildView();
    }

    @SuppressWarnings("unchecked")
    private VBox buildView() {
        VBox container = new VBox(16);
        container.setFillWidth(true);

        Label title = new Label("Machine Learning Laboratory");
        title.getStyleClass().add("page-title");
        Label subtitle = new Label("Train, test, compare, save, and reset anomaly detection models on synthetic labelled datasets");
        subtitle.getStyleClass().add("page-subtitle");

        trainSizeBox.getItems().addAll(1_000, 5_000, 10_000);
        trainSizeBox.getSelectionModel().select(Integer.valueOf(5_000));

        Button trainBtn = new Button("Train & Compare Models");
        trainBtn.getStyleClass().add("btn-primary");
        trainBtn.setOnAction(e -> {
            int trainSize = trainSizeBox.getValue();
            int testSize = Math.max(500, trainSize / 3);
            trainBtn.setDisable(true);
            statusLabel.setText("Training models on background thread...");
            service.trainAndEvaluateMlAsync(trainSize, testSize).whenComplete((results, ex) -> Platform.runLater(() -> {
                trainBtn.setDisable(false);
                if (ex != null) {
                    statusLabel.setText("Training failed: " + ex.getMessage());
                } else {
                    displayResults(results);
                }
            }));
        });

        Button saveBtn = new Button("Save Models");
        saveBtn.getStyleClass().add("btn-success");
        saveBtn.setOnAction(e -> {
            try {
                service.getMlLabService().saveModels(MODEL_FILE);
                statusLabel.setText("Saved trained models to " + MODEL_FILE.toAbsolutePath());
            } catch (Exception ex) {
                statusLabel.setText("Save failed: " + ex.getMessage());
            }
        });

        Button loadBtn = new Button("Reload Models");
        loadBtn.getStyleClass().add("btn-secondary");
        loadBtn.setOnAction(e -> {
            try {
                service.getMlLabService().loadModels(MODEL_FILE);
                statusLabel.setText(service.getMlLabService().getTrainingStatus());
            } catch (Exception ex) {
                statusLabel.setText("Reload failed: " + ex.getMessage());
            }
        });

        Button resetBtn = new Button("Reset Models");
        resetBtn.getStyleClass().add("btn-danger");
        resetBtn.setOnAction(e -> {
            service.getMlLabService().resetModels();
            evalData.clear();
            metricsChart.getData().clear();
            statusLabel.setText("Models reset.");
        });

        HBox controls = new HBox(10, new Label("Training Samples:"), trainSizeBox, trainBtn, saveBtn, loadBtn, resetBtn);
        controls.setAlignment(Pos.CENTER_LEFT);
        VBox controlCard = new VBox(8, controls, statusLabel);
        controlCard.getStyleClass().add("card");

        TableView<ModelEvaluationResult> table = new TableView<>(evalData);
        table.setPrefHeight(180);

        TableColumn<ModelEvaluationResult, String> nameCol = new TableColumn<>("Algorithm");
        nameCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().modelName()));
        nameCol.setPrefWidth(190);

        TableColumn<ModelEvaluationResult, String> accCol = new TableColumn<>("Accuracy");
        accCol.setCellValueFactory(c -> new SimpleStringProperty(String.format("%.1f%%", c.getValue().accuracy() * 100)));
        accCol.setPrefWidth(85);

        TableColumn<ModelEvaluationResult, String> precCol = new TableColumn<>("Precision");
        precCol.setCellValueFactory(c -> new SimpleStringProperty(String.format("%.1f%%", c.getValue().precision() * 100)));
        precCol.setPrefWidth(85);

        TableColumn<ModelEvaluationResult, String> recCol = new TableColumn<>("Recall");
        recCol.setCellValueFactory(c -> new SimpleStringProperty(String.format("%.1f%%", c.getValue().recall() * 100)));
        recCol.setPrefWidth(85);

        TableColumn<ModelEvaluationResult, String> f1Col = new TableColumn<>("F1-Score");
        f1Col.setCellValueFactory(c -> new SimpleStringProperty(String.format("%.1f%%", c.getValue().f1Score() * 100)));
        f1Col.setPrefWidth(85);

        TableColumn<ModelEvaluationResult, String> cmCol = new TableColumn<>("Confusion Matrix (TP/FP/TN/FN)");
        cmCol.setCellValueFactory(c -> new SimpleStringProperty(String.format("%d / %d / %d / %d",
                c.getValue().truePositives(), c.getValue().falsePositives(),
                c.getValue().trueNegatives(), c.getValue().falseNegatives())));
        cmCol.setPrefWidth(210);

        TableColumn<ModelEvaluationResult, String> timeCol = new TableColumn<>("Train (ms)");
        timeCol.setCellValueFactory(c -> new SimpleStringProperty(String.format("%.2f", c.getValue().trainingTimeMs())));
        timeCol.setPrefWidth(85);

        table.getColumns().setAll(List.of(nameCol, accCol, precCol, recCol, f1Col, cmCol, timeCol));

        metricsChart.setAnimated(false);
        metricsChart.setPrefHeight(250);
        VBox.setVgrow(metricsChart, Priority.ALWAYS);
        VBox chartCard = new VBox(8, metricsChart);
        chartCard.getStyleClass().add("card");

        container.getChildren().addAll(new VBox(3, title, subtitle), controlCard, table, chartCard);
        return container;
    }

    private void displayResults(List<ModelEvaluationResult> results) {
        statusLabel.setText(service.getMlLabService().getTrainingStatus());
        evalData.setAll(results);
        metricsChart.getData().clear();

        XYChart.Series<String, Number> accSeries = new XYChart.Series<>();
        accSeries.setName("Accuracy %");
        XYChart.Series<String, Number> precSeries = new XYChart.Series<>();
        precSeries.setName("Precision %");
        XYChart.Series<String, Number> recSeries = new XYChart.Series<>();
        recSeries.setName("Recall %");
        XYChart.Series<String, Number> f1Series = new XYChart.Series<>();
        f1Series.setName("F1 %");

        for (ModelEvaluationResult r : results) {
            accSeries.getData().add(new XYChart.Data<>(r.modelName(), r.accuracy() * 100));
            precSeries.getData().add(new XYChart.Data<>(r.modelName(), r.precision() * 100));
            recSeries.getData().add(new XYChart.Data<>(r.modelName(), r.recall() * 100));
            f1Series.getData().add(new XYChart.Data<>(r.modelName(), r.f1Score() * 100));
        }
        metricsChart.getData().addAll(accSeries, precSeries, recSeries, f1Series);
    }

    @Override
    public Node getView() {
        return root;
    }

    @Override
    public void refresh(DashboardSnapshot snapshot) {
        List<ModelEvaluationResult> last = service.getMlLabService().getLastEvaluations();
        if (!last.isEmpty() && evalData.isEmpty()) {
            displayResults(last);
        }
    }
}
