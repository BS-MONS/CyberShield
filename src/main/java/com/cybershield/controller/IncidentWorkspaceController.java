package com.cybershield.controller;

import com.cybershield.ai.SecurityIncident;
import com.cybershield.model.DashboardSnapshot;
import com.cybershield.model.NetworkEvent;
import com.cybershield.service.CyberShieldService;
import com.cybershield.util.TimeUtils;
import javafx.beans.property.SimpleIntegerProperty;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.ListView;
import javafx.scene.control.SplitPane;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextField;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

public class IncidentWorkspaceController implements DashboardPage {

    private final CyberShieldService service;
    private final VBox root;

    private final ObservableList<SecurityIncident> incidentList = FXCollections.observableArrayList();
    private final ObservableList<String> timelineItems = FXCollections.observableArrayList();
    private final ObservableList<String> noteItems = FXCollections.observableArrayList();
    private final ObservableList<String> relatedEventItems = FXCollections.observableArrayList();

    private final Label selectedTitle = new Label("Select an incident from the queue to investigate");
    private final ComboBox<String> statusBox = new ComboBox<>();
    private final ComboBox<String> priorityBox = new ComboBox<>();
    private final TextField noteField = new TextField();
    private SecurityIncident selectedIncident;

    public IncidentWorkspaceController(CyberShieldService service) {
        this.service = service;
        this.root = buildView();
    }

    @SuppressWarnings("unchecked")
    private VBox buildView() {
        VBox container = new VBox(14);
        container.setFillWidth(true);

        Label title = new Label("Incident Investigation Workspace");
        title.getStyleClass().add("page-title");
        Label subtitle = new Label("Triage correlated security incidents, inspect forensic evidence, add analyst notes, and export reports");
        subtitle.getStyleClass().add("page-subtitle");

        TableView<SecurityIncident> incTable = new TableView<>(incidentList);
        TableColumn<SecurityIncident, String> idCol = new TableColumn<>("ID");
        idCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getId()));
        idCol.setPrefWidth(100);
        TableColumn<SecurityIncident, String> ipCol = new TableColumn<>("Source IP");
        ipCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getSourceIp()));
        ipCol.setPrefWidth(115);
        TableColumn<SecurityIncident, String> prioCol = new TableColumn<>("Priority");
        prioCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getPriority()));
        prioCol.setPrefWidth(95);
        TableColumn<SecurityIncident, String> statCol = new TableColumn<>("Status");
        statCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getStatus()));
        statCol.setPrefWidth(100);
        TableColumn<SecurityIncident, Number> riskCol = new TableColumn<>("Risk");
        riskCol.setCellValueFactory(c -> new SimpleIntegerProperty(c.getValue().getMaxRiskScore()));
        riskCol.setPrefWidth(60);

        incTable.getColumns().addAll(idCol, ipCol, prioCol, statCol, riskCol);
        incTable.getSelectionModel().selectedItemProperty().addListener((obs, o, sel) -> {
            if (sel != null) {
                loadIncident(sel);
            }
        });

        statusBox.getItems().addAll("OPEN", "INVESTIGATING", "CONTAINED", "RESOLVED");
        priorityBox.getItems().addAll("P1-CRITICAL", "P2-HIGH", "P3-MEDIUM", "P4-LOW");

        Button updateBtn = new Button("Update Case");
        updateBtn.getStyleClass().add("btn-primary");
        updateBtn.setOnAction(e -> {
            if (selectedIncident != null) {
                if (statusBox.getValue() != null) selectedIncident.setStatus(statusBox.getValue());
                if (priorityBox.getValue() != null) selectedIncident.setPriority(priorityBox.getValue());
                refresh(service.captureDashboardSnapshot());
            }
        });

        Button exportCaseBtn = new Button("Export Case TXT");
        exportCaseBtn.getStyleClass().add("btn-secondary");
        exportCaseBtn.setOnAction(e -> exportSelectedCase());

        HBox caseControls = new HBox(10, new Label("Status:"), statusBox, new Label("Priority:"), priorityBox, updateBtn, exportCaseBtn);
        caseControls.setAlignment(Pos.CENTER_LEFT);

        noteField.setPromptText("Add analyst investigation note...");
        HBox.setHgrow(noteField, Priority.ALWAYS);
        Button addNoteBtn = new Button("Add Note");
        addNoteBtn.getStyleClass().add("btn-success");
        addNoteBtn.setOnAction(e -> {
            if (selectedIncident != null && !noteField.getText().isBlank()) {
                selectedIncident.addInvestigationNote(noteField.getText());
                noteField.clear();
                noteItems.setAll(selectedIncident.getInvestigationNotesSnapshot());
            }
        });

        ListView<String> timelineView = new ListView<>(timelineItems);
        timelineView.setPrefHeight(130);
        ListView<String> notesView = new ListView<>(noteItems);
        notesView.setPrefHeight(110);
        ListView<String> eventsView = new ListView<>(relatedEventItems);
        eventsView.setPrefHeight(130);

        VBox rightPane = new VBox(10,
                selectedTitle,
                caseControls,
                new Label("Incident Timeline & Evidence:"), timelineView,
                new Label("Associated Network Events:"), eventsView,
                new Label("Investigation Notes:"), new HBox(8, noteField, addNoteBtn), notesView);
        rightPane.getStyleClass().add("card");

        SplitPane split = new SplitPane(incTable, rightPane);
        split.setDividerPositions(0.42);
        VBox.setVgrow(split, Priority.ALWAYS);

        container.getChildren().addAll(new VBox(3, title, subtitle), split);
        return container;
    }

    private void loadIncident(SecurityIncident inc) {
        this.selectedIncident = inc;
        selectedTitle.setText(String.format("%s | %s (%s) | Risk: %d/100 | Action: %s",
                inc.getId(), inc.getTitle(), inc.getSourceIp(), inc.getMaxRiskScore(), inc.getRecommendedAction()));
        statusBox.setValue(inc.getStatus());
        priorityBox.setValue(inc.getPriority());
        timelineItems.setAll(inc.getTimelineSnapshot());
        noteItems.setAll(inc.getInvestigationNotesSnapshot());

        List<String> related = service.getAllBufferedEvents().stream()
                .filter(ev -> ev.getSourceIp().equals(inc.getSourceIp()))
                .limit(25)
                .map(ev -> String.format("[%s] %s -> %s:%d (%s, Risk %d)",
                        TimeUtils.formatShort(ev.getTimestamp()), ev.getSourceIp(),
                        ev.getDestinationIp(), ev.getPort(), ev.getEventType(), ev.getRiskScore()))
                .toList();
        relatedEventItems.setAll(related);
    }

    private void exportSelectedCase() {
        if (selectedIncident == null) return;
        Path out = Path.of("incident-" + selectedIncident.getId() + ".txt");
        try {
            String content = "INCIDENT REPORT: " + selectedIncident.getId() + "\n"
                    + "Source IP: " + selectedIncident.getSourceIp() + "\n"
                    + "Priority: " + selectedIncident.getPriority() + " | Status: " + selectedIncident.getStatus() + "\n"
                    + "Timeline:\n" + String.join("\n", selectedIncident.getTimelineSnapshot()) + "\n\n"
                    + "Analyst Notes:\n" + String.join("\n", selectedIncident.getInvestigationNotesSnapshot()) + "\n";
            Files.writeString(out, content);
            new Alert(Alert.AlertType.INFORMATION, "Exported incident report to " + out.toAbsolutePath()).showAndWait();
        } catch (Exception ex) {
            new Alert(Alert.AlertType.ERROR, "Export failed: " + ex.getMessage()).showAndWait();
        }
    }

    @Override
    public Node getView() {
        return root;
    }

    @Override
    public void refresh(DashboardSnapshot snapshot) {
        incidentList.setAll(service.getPrioritizedIncidents());
    }
}
