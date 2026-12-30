package com.cybershield.controller;

import com.cybershield.ai.DeviceBehavioralProfile;
import com.cybershield.ai.ModelEvaluationResult;
import com.cybershield.ai.SecurityIncident;
import com.cybershield.model.DashboardSnapshot;
import com.cybershield.service.CyberShieldService;
import javafx.beans.property.SimpleIntegerProperty;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ListView;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;

import java.util.Comparator;
import java.util.List;

public class AiIntelligenceController implements DashboardPage {

    private final CyberShieldService service;
    private final VBox root;

    private final Label modelStatusLabel = new Label("Model Status: Initializing...");
    private final Label accuracyStatsLabel = new Label("Accuracy: - | FPR: - | FNR: - | Deduplicated Alerts: 0");

    private final ObservableList<DeviceBehavioralProfile> profileData = FXCollections.observableArrayList();
    private final ObservableList<SecurityIncident> incidentData = FXCollections.observableArrayList();
    private final ObservableList<String> timelineData = FXCollections.observableArrayList();

    private final TextField questionField = new TextField();
    private final TextArea assistantOutput = new TextArea();

    public AiIntelligenceController(CyberShieldService service) {
        this.service = service;
        this.root = buildView();
    }

    @SuppressWarnings("unchecked")
    private VBox buildView() {
        VBox container = new VBox(16);
        container.setFillWidth(true);

        Label title = new Label("AI Intelligence & Incident Correlation");
        title.getStyleClass().add("page-title");
        Label subtitle = new Label("Hybrid Rule + Statistical + ML anomaly detection, behavioral profiling, and analytical assistant");
        subtitle.getStyleClass().add("page-subtitle");

        VBox statusCard = new VBox(6, modelStatusLabel, accuracyStatsLabel);
        statusCard.getStyleClass().add("card");

TableView<DeviceBehavioralProfile> profileTable = new TableView<>(profileData);
        profileTable.setPrefHeight(210);

        TableColumn<DeviceBehavioralProfile, String> hostCol = new TableColumn<>("Device");
        hostCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getHostName() + " (" + c.getValue().getIpAddress() + ")"));
        hostCol.setPrefWidth(190);

        TableColumn<DeviceBehavioralProfile, Number> connCol = new TableColumn<>("Conns");
        connCol.setCellValueFactory(c -> new SimpleIntegerProperty(c.getValue().getTotalConnections()));
        connCol.setPrefWidth(70);

        TableColumn<DeviceBehavioralProfile, String> bytesCol = new TableColumn<>("Normal Mean Bytes");
        bytesCol.setCellValueFactory(c -> new SimpleStringProperty(String.format("%,.0f B", c.getValue().getMeanBytes())));
        bytesCol.setPrefWidth(130);

        TableColumn<DeviceBehavioralProfile, String> avgRiskCol = new TableColumn<>("Avg Risk");
        avgRiskCol.setCellValueFactory(c -> new SimpleStringProperty(String.format("%.1f", c.getValue().getAverageHistoricalRisk())));
        avgRiskCol.setPrefWidth(80);

        TableColumn<DeviceBehavioralProfile, String> devCol = new TableColumn<>("Deviation (Z)");
        devCol.setCellValueFactory(c -> new SimpleStringProperty(String.format("%.2f", c.getValue().getLastBehavioralDeviation())));
        devCol.setPrefWidth(100);

        TableColumn<DeviceBehavioralProfile, String> stateCol = new TableColumn<>("Profile State");
        stateCol.setCellValueFactory(c -> new SimpleStringProperty(
                c.getValue().isIsolated() ? "ISOLATED" : (c.getValue().isHighSensitivity() ? "HIGH-SENS" : "NORMAL")));
        stateCol.setPrefWidth(110);

        profileTable.getColumns().addAll(hostCol, connCol, bytesCol, avgRiskCol, devCol, stateCol);
        VBox profileCard = new VBox(8, sectionLabel("Device Behavioral Profiles & Risk Rankings"), profileTable);
        profileCard.getStyleClass().add("card");

TableView<SecurityIncident> incTable = new TableView<>(incidentData);
        incTable.setPrefHeight(190);
        HBox.setHgrow(incTable, Priority.ALWAYS);

        TableColumn<SecurityIncident, String> incIdCol = new TableColumn<>("Incident");
        incIdCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getId()));
        incIdCol.setPrefWidth(105);

        TableColumn<SecurityIncident, String> incIpCol = new TableColumn<>("Source IP");
        incIpCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getSourceIp()));
        incIpCol.setPrefWidth(115);

        TableColumn<SecurityIncident, String> incSevCol = new TableColumn<>("Severity");
        incSevCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getSeverity().name()));
        incSevCol.setPrefWidth(85);

        TableColumn<SecurityIncident, Number> incRiskCol = new TableColumn<>("Max Risk");
        incRiskCol.setCellValueFactory(c -> new SimpleIntegerProperty(c.getValue().getMaxRiskScore()));
        incRiskCol.setPrefWidth(75);

        TableColumn<SecurityIncident, Number> incCntCol = new TableColumn<>("Alerts");
        incCntCol.setCellValueFactory(c -> new SimpleIntegerProperty(c.getValue().getAlertCount()));
        incCntCol.setPrefWidth(65);

        incTable.getColumns().addAll(incIdCol, incIpCol, incSevCol, incRiskCol, incCntCol);

        ListView<String> timelineList = new ListView<>(timelineData);
        timelineList.setPrefHeight(190);
        timelineList.setPrefWidth(430);

        incTable.getSelectionModel().selectedItemProperty().addListener((obs, o, sel) -> {
            if (sel != null) {
                timelineData.setAll(sel.getTimelineSnapshot());
            }
        });

        HBox incRow = new HBox(12, incTable, timelineList);
        VBox incCard = new VBox(8, sectionLabel("Correlated Security Incidents & Timelines"), incRow);
        incCard.getStyleClass().add("card");

questionField.setPromptText("Ask the Rule-Based Analytical Assistant (e.g., 'Which device presents the highest risk?')...");
        HBox.setHgrow(questionField, Priority.ALWAYS);
        Button askBtn = new Button("Ask Assistant");
        askBtn.getStyleClass().add("btn-primary");
        askBtn.setOnAction(e -> askQuestion(questionField.getText()));

        Button q1 = quickBtn("Highest risk device?");
        Button q2 = quickBtn("Why was an IP blocked?");
        Button q3 = quickBtn("What happened last hour?");
        Button q4 = quickBtn("Recommended response?");
        Button q5 = quickBtn("Engine efficiency?");

        assistantOutput.setEditable(false);
        assistantOutput.setWrapText(true);
        assistantOutput.setPrefRowCount(4);
        assistantOutput.setText("[Rule-Based Analytical Assistant | Queries Live CyberShield Telemetry Only]");

        VBox assistantCard = new VBox(10,
                sectionLabel("AI Security Assistant (Rule-Based Analytical Engine)"),
                new HBox(10, questionField, askBtn),
                new HBox(8, q1, q2, q3, q4, q5),
                assistantOutput);
        assistantCard.getStyleClass().add("card");

        container.getChildren().addAll(new VBox(3, title, subtitle), statusCard, profileCard, incCard, assistantCard);
        return container;
    }

    private Button quickBtn(String text) {
        Button b = new Button(text);
        b.getStyleClass().add("btn-secondary");
        b.setOnAction(e -> {
            questionField.setText(text);
            askQuestion(text);
        });
        return b;
    }

    private void askQuestion(String q) {
        assistantOutput.setText(service.askAssistant(q));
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
        modelStatusLabel.setText("ML Status: " + service.getMlLabService().getTrainingStatus());
        List<ModelEvaluationResult> evals = service.getMlLabService().getLastEvaluations();
        if (!evals.isEmpty()) {
            ModelEvaluationResult primary = evals.get(0);
            accuracyStatsLabel.setText(String.format(
                    "%s -> Accuracy: %.1f%% | Precision: %.1f%% | Recall: %.1f%% | FPR: %.1f%% | FNR: %.1f%% | Deduplicated Alerts: %d",
                    primary.modelName(), primary.accuracy() * 100, primary.precision() * 100, primary.recall() * 100,
                    primary.falsePositiveRate() * 100, primary.falseNegativeRate() * 100, service.getDeduplicatedAlertCount()));
        }

        List<DeviceBehavioralProfile> sortedProfiles = service.getDeviceProfiles().stream()
                .sorted(Comparator.comparingDouble(DeviceBehavioralProfile::getAverageHistoricalRisk).reversed())
                .toList();
        profileData.setAll(sortedProfiles);

        List<SecurityIncident> incidents = service.getPrioritizedIncidents();
        incidentData.setAll(incidents);
        if (!incidents.isEmpty() && timelineData.isEmpty()) {
            timelineData.setAll(incidents.get(0).getTimelineSnapshot());
        }
    }
}
