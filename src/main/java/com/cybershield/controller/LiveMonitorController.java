package com.cybershield.controller;

import com.cybershield.model.DashboardSnapshot;
import com.cybershield.model.EventType;
import com.cybershield.model.NetworkEvent;
import com.cybershield.service.CyberShieldService;
import com.cybershield.util.TimeUtils;
import javafx.beans.property.SimpleIntegerProperty;
import javafx.beans.property.SimpleLongProperty;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.CheckBox;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.TableCell;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextField;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;

import java.util.List;
import java.util.Locale;

public class LiveMonitorController implements DashboardPage {

    private final CyberShieldService service;
    private final VBox root;
    private final ObservableList<NetworkEvent> tableData = FXCollections.observableArrayList();

    private final TextField searchField = new TextField();
    private final ComboBox<String> typeFilter = new ComboBox<>();
    private final CheckBox suspiciousOnlyCheck = new CheckBox("Suspicious Only");
    private final Label countLabel = new Label("Showing 0 events");

    public LiveMonitorController(CyberShieldService service) {
        this.service = service;
        this.root = buildView();
    }

    @SuppressWarnings("unchecked")
    private VBox buildView() {
        VBox container = new VBox(16);
        container.setFillWidth(true);

        Label title = new Label("Live Events");
        title.getStyleClass().add("page-title");
        Label subtitle = new Label("Real-time stream of simulated network and authentication events");
        subtitle.getStyleClass().add("page-subtitle");

        searchField.setPromptText("Search IP, host, tags, or details...");
        searchField.setPrefWidth(280);
        typeFilter.getItems().add("All Types");
        for (EventType t : EventType.values()) {
            typeFilter.getItems().add(t.name());
        }
        typeFilter.getSelectionModel().selectFirst();
        countLabel.getStyleClass().add("secondary-label");

        HBox filterBar = new HBox(12, searchField, typeFilter, suspiciousOnlyCheck, countLabel);
        filterBar.setAlignment(Pos.CENTER_LEFT);

        TableView<NetworkEvent> table = new TableView<>(tableData);
        VBox.setVgrow(table, Priority.ALWAYS);

        TableColumn<NetworkEvent, String> timeCol = new TableColumn<>("Timestamp");
        timeCol.setCellValueFactory(c -> new SimpleStringProperty(TimeUtils.formatShort(c.getValue().getTimestamp())));
        timeCol.setPrefWidth(110);

        TableColumn<NetworkEvent, String> srcCol = new TableColumn<>("Source IP");
        srcCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getSourceIp()));
        srcCol.setPrefWidth(125);

        TableColumn<NetworkEvent, String> dstCol = new TableColumn<>("Destination IP");
        dstCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getDestinationIp()));
        dstCol.setPrefWidth(125);

        TableColumn<NetworkEvent, String> hostCol = new TableColumn<>("Host");
        hostCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getSourceHost()));
        hostCol.setPrefWidth(95);

        TableColumn<NetworkEvent, Number> portCol = new TableColumn<>("Port");
        portCol.setCellValueFactory(c -> new SimpleIntegerProperty(c.getValue().getPort()));
        portCol.setPrefWidth(65);

        TableColumn<NetworkEvent, String> typeCol = new TableColumn<>("Event Type");
        typeCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getEventType().getDisplayName()));
        typeCol.setPrefWidth(160);

        TableColumn<NetworkEvent, Number> bytesCol = new TableColumn<>("Bytes");
        bytesCol.setCellValueFactory(c -> new SimpleLongProperty(c.getValue().getBytesTransferred()));
        bytesCol.setPrefWidth(90);

        TableColumn<NetworkEvent, Number> riskCol = new TableColumn<>("Risk");
        riskCol.setCellValueFactory(c -> new SimpleIntegerProperty(c.getValue().getRiskScore()));
        riskCol.setPrefWidth(75);
        riskCol.setCellFactory(col -> new TableCell<>() {
            @Override
            protected void updateItem(Number item, boolean empty) {
                super.updateItem(item, empty);
                if (empty || item == null) {
                    setText(null);
                    setText(null);
                    setGraphic(null);
                    setStyle("");
                } else {
                    int score = item.intValue();
                    String dotColor = score >= 80 ? "#D65D65" : (score >= 40 ? "#C69A48" : "#459B76");
                    javafx.scene.shape.Circle dot = new javafx.scene.shape.Circle(4, javafx.scene.paint.Color.web(dotColor));
                    Label num = new Label(String.valueOf(score));
                    num.getStyleClass().add("mono-text");
                    HBox box = new HBox(6, dot, num);
                    box.setAlignment(Pos.CENTER_LEFT);
                    setGraphic(box);
                    setText(null);
                }
            }
        });

        TableColumn<NetworkEvent, String> detailsCol = new TableColumn<>("Details");
        detailsCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getDetails()));
        detailsCol.setPrefWidth(260);

        table.getColumns().addAll(timeCol, srcCol, dstCol, hostCol, portCol, typeCol, bytesCol, riskCol, detailsCol);

        VBox detailPanel = new VBox(10);
        detailPanel.getStyleClass().add("surface-panel");
        detailPanel.setPrefWidth(300);
        detailPanel.setMinWidth(260);
        Label detailHeading = new Label("Event Details");
        detailHeading.getStyleClass().add("section-title");
        Label detailBody = new Label("Select an event row to inspect packet metadata and risk context.");
        detailBody.getStyleClass().add("secondary-label");
        detailBody.setWrapText(true);
        detailPanel.getChildren().addAll(detailHeading, detailBody);

        table.getSelectionModel().selectedItemProperty().addListener((obs, oldEv, ev) -> {
            if (ev == null) {
                detailBody.setText("Select an event row to inspect packet metadata and risk context.");
            } else {
                detailBody.setText(
                        "Time: " + TimeUtils.formatShort(ev.getTimestamp()) + "\n"
                        + "Source: " + ev.getSourceIp() + " (" + ev.getSourceHost() + ")\n"
                        + "Destination: " + ev.getDestinationIp() + ":" + ev.getPort() + "\n"
                        + "Type: " + ev.getEventType().getDisplayName() + "\n"
                        + "Bytes: " + ev.getBytesTransferred() + "\n"
                        + "Risk Score: " + ev.getRiskScore() + "/100\n\n"
                        + ev.getDetails()
                );
            }
        });

        javafx.scene.control.SplitPane split = new javafx.scene.control.SplitPane(table, detailPanel);
        split.setDividerPositions(0.76);
        split.setStyle("-fx-background-color: transparent; -fx-padding: 0;");
        VBox.setVgrow(split, Priority.ALWAYS);

        searchField.textProperty().addListener((obs, o, n) -> refreshTable());
        typeFilter.valueProperty().addListener((obs, o, n) -> refreshTable());
        suspiciousOnlyCheck.selectedProperty().addListener((obs, o, n) -> refreshTable());

        container.getChildren().addAll(new VBox(4, title, subtitle), filterBar, split);
        return container;
    }

    private void refreshTable() {
        String query = searchField.getText() != null ? searchField.getText().trim().toLowerCase(Locale.ROOT) : "";
        String selectedType = typeFilter.getValue();
        boolean onlySuspicious = suspiciousOnlyCheck.isSelected();

        List<NetworkEvent> recent = service.getRecentEvents(300);
        List<NetworkEvent> filtered = recent.stream()
                .filter(e -> !onlySuspicious || e.isSuspicious())
                .filter(e -> selectedType == null || "All Types".equals(selectedType) || "ALL TYPES".equals(selectedType) || e.getEventType().name().equals(selectedType))
                .filter(e -> query.isEmpty()
                        || e.getSourceIp().toLowerCase(Locale.ROOT).contains(query)
                        || e.getDestinationIp().toLowerCase(Locale.ROOT).contains(query)
                        || e.getSourceHost().toLowerCase(Locale.ROOT).contains(query)
                        || e.getDetails().toLowerCase(Locale.ROOT).contains(query))
                .toList();

        tableData.setAll(filtered);
        countLabel.setText("Showing " + filtered.size() + " recent events");
    }

    @Override
    public Node getView() {
        return root;
    }

    @Override
    public void refresh(DashboardSnapshot snapshot) {
        refreshTable();
    }
}
