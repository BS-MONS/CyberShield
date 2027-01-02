package com.cybershield.controller;

import com.cybershield.model.DashboardSnapshot;
import com.cybershield.model.EventType;
import com.cybershield.model.NetworkEvent;
import com.cybershield.service.CyberShieldService;
import com.cybershield.util.TimeUtils;
import javafx.beans.property.SimpleIntegerProperty;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.Separator;
import javafx.scene.control.SplitPane;
import javafx.scene.control.TableCell;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextField;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;
import javafx.scene.paint.Color;
import javafx.scene.shape.Circle;

import java.util.List;
import java.util.Locale;

public class LiveMonitorController implements DashboardPage {

    private final CyberShieldService service;
    private final VBox root;
    private final ObservableList<NetworkEvent> tableData = FXCollections.observableArrayList();

    private final TextField searchField = new TextField();
    private final ComboBox<String> typeFilter = new ComboBox<>();
    private final CheckBox suspiciousOnlyCheck = new CheckBox("Suspicious Only");
    private final Label countLabel = new Label("0 events");
    private NetworkEvent selectedEvent;

    public LiveMonitorController(CyberShieldService service) {
        this.service = service;
        this.root = buildView();
    }

    @SuppressWarnings("unchecked")
    private VBox buildView() {
        VBox container = new VBox(14);
        container.setFillWidth(true);

        Label title = new Label("Live Events");
        title.getStyleClass().add("page-title");
        Label subtitle = new Label("Real-time stream of simulated network and authentication events");
        subtitle.getStyleClass().add("page-subtitle");

        searchField.setPromptText("Search IP, host, or details...");
        searchField.setPrefWidth(260);
        typeFilter.getItems().add("All Types");
        for (EventType t : EventType.values()) {
            typeFilter.getItems().add(t.name());
        }
        typeFilter.getSelectionModel().selectFirst();
        countLabel.getStyleClass().add("pill-badge-blue");

        Region barSpacer = new Region();
        HBox.setHgrow(barSpacer, Priority.ALWAYS);
        HBox filterBar = new HBox(10, searchField, typeFilter, suspiciousOnlyCheck, barSpacer, countLabel);
        filterBar.setAlignment(Pos.CENTER_LEFT);

        TableView<NetworkEvent> table = new TableView<>(tableData);
        table.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY_FLEX_LAST_COLUMN);
        table.setPlaceholder(new Label("Start simulation or click Inject 10k to see live events."));

        TableColumn<NetworkEvent, String> timeCol = new TableColumn<>("Timestamp");
        timeCol.setCellValueFactory(c -> new SimpleStringProperty(TimeUtils.formatShort(c.getValue().getTimestamp())));
        timeCol.setPrefWidth(100);
        timeCol.setCellFactory(col -> monoCell());

        TableColumn<NetworkEvent, String> srcCol = new TableColumn<>("Source IP");
        srcCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getSourceIp()));
        srcCol.setPrefWidth(115);
        srcCol.setCellFactory(col -> monoCell());

        TableColumn<NetworkEvent, String> dstCol = new TableColumn<>("Destination IP");
        dstCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getDestinationIp()));
        dstCol.setPrefWidth(115);
        dstCol.setCellFactory(col -> monoCell());

        TableColumn<NetworkEvent, String> hostCol = new TableColumn<>("Host");
        hostCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getSourceHost()));
        hostCol.setPrefWidth(88);

        TableColumn<NetworkEvent, String> portCol = new TableColumn<>("Port");
        portCol.setCellValueFactory(c -> new SimpleStringProperty(String.valueOf(c.getValue().getPort())));
        portCol.setPrefWidth(58);
        portCol.setCellFactory(col -> monoCell());

        TableColumn<NetworkEvent, String> typeCol = new TableColumn<>("Event Type");
        typeCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getEventType().getDisplayName()));
        typeCol.setPrefWidth(155);

        TableColumn<NetworkEvent, String> bytesCol = new TableColumn<>("Size");
        bytesCol.setCellValueFactory(c -> new SimpleStringProperty(formatBytes(c.getValue().getBytesTransferred())));
        bytesCol.setPrefWidth(80);
        bytesCol.setCellFactory(col -> monoCell());

        TableColumn<NetworkEvent, Number> riskCol = new TableColumn<>("Risk");
        riskCol.setCellValueFactory(c -> new SimpleIntegerProperty(c.getValue().getRiskScore()));
        riskCol.setPrefWidth(72);
        riskCol.setCellFactory(col -> new TableCell<>() {
            @Override
            protected void updateItem(Number item, boolean empty) {
                super.updateItem(item, empty);
                if (empty || item == null) {
                    setText(null);
                    setGraphic(null);
                } else {
                    int score = item.intValue();
                    String dotColor = score >= 80 ? "#EF4444" : (score >= 40 ? "#F59E0B" : "#38BDF8");
                    Circle dot = new Circle(4, Color.web(dotColor));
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
        detailsCol.setPrefWidth(200);

        table.getColumns().addAll(timeCol, srcCol, dstCol, hostCol, portCol, typeCol, bytesCol, riskCol, detailsCol);

        VBox detailPanel = new VBox(12);
        detailPanel.getStyleClass().add("surface-panel");
        detailPanel.setMinWidth(270);
        detailPanel.setPrefWidth(300);

        Label detailHeading = new Label("Event Details");
        detailHeading.getStyleClass().add("section-title");
        Label detailSub = new Label("Select an event row to inspect metadata.");
        detailSub.getStyleClass().add("secondary-label");
        detailSub.setWrapText(true);

        Label srcVal = new Label("—");
        srcVal.getStyleClass().add("mono-text");
        Label dstVal = new Label("—");
        dstVal.getStyleClass().add("mono-text");
        Label typeVal = new Label("—");
        Label sizeVal = new Label("—");
        sizeVal.getStyleClass().add("mono-text");
        Label riskVal = new Label("—");
        riskVal.getStyleClass().add("mono-text");
        Label descVal = new Label("—");
        descVal.setWrapText(true);
        descVal.getStyleClass().add("secondary-label");

        Button blockSrcBtn = new Button("Block Source IP");
        blockSrcBtn.getStyleClass().add("btn-danger");
        blockSrcBtn.setMaxWidth(Double.MAX_VALUE);
        blockSrcBtn.setDisable(true);
        blockSrcBtn.setOnAction(e -> {
            if (selectedEvent != null) {
                String ip = selectedEvent.getSourceIp();
                if (service.isIpBlocked(ip)) service.unblockIp(ip);
                else service.blockIp(ip, selectedEvent.getEventType().getDisplayName(), selectedEvent.getRiskScore());
                blockSrcBtn.setText(service.isIpBlocked(ip) ? "Unblock Source IP" : "Block Source IP");
            }
        });

        detailPanel.getChildren().addAll(
                detailHeading, detailSub, new Separator(),
                fieldRow("Source", srcVal),
                fieldRow("Destination", dstVal),
                fieldRow("Event Type", typeVal),
                fieldRow("Payload Size", sizeVal),
                fieldRow("Risk Score", riskVal),
                fieldRow("Details", descVal),
                new Separator(),
                blockSrcBtn
        );

        table.getSelectionModel().selectedItemProperty().addListener((obs, oldEv, ev) -> {
            selectedEvent = ev;
            if (ev == null) {
                detailSub.setText("Select an event row to inspect metadata.");
                blockSrcBtn.setDisable(true);
            } else {
                detailSub.setText("Captured at " + TimeUtils.formatFull(ev.getTimestamp()));
                srcVal.setText(ev.getSourceIp() + " (" + ev.getSourceHost() + ")");
                dstVal.setText(ev.getDestinationIp() + ":" + ev.getPort());
                typeVal.setText(ev.getEventType().getDisplayName());
                sizeVal.setText(formatBytes(ev.getBytesTransferred()));
                riskVal.setText(ev.getRiskScore() + " / 100");
                descVal.setText(ev.getDetails());
                blockSrcBtn.setDisable(false);
                blockSrcBtn.setText(service.isIpBlocked(ev.getSourceIp()) ? "Unblock Source IP" : "Block Source IP");
            }
        });

        SplitPane split = new SplitPane(table, detailPanel);
        split.setDividerPositions(0.75);
        VBox.setVgrow(split, Priority.ALWAYS);

        searchField.textProperty().addListener((obs, o, n) -> refreshTable());
        typeFilter.valueProperty().addListener((obs, o, n) -> refreshTable());
        suspiciousOnlyCheck.selectedProperty().addListener((obs, o, n) -> refreshTable());

        container.getChildren().addAll(new VBox(3, title, subtitle), filterBar, split);
        return container;
    }

    private VBox fieldRow(String label, Label value) {
        Label k = new Label(label);
        k.getStyleClass().add("muted-label");
        return new VBox(2, k, value);
    }

    private TableCell<NetworkEvent, String> monoCell() {
        return new TableCell<>() {
            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                setText(empty ? null : item);
                if (!empty && !getStyleClass().contains("mono-text")) {
                    getStyleClass().add("mono-text");
                }
            }
        };
    }

    private String formatBytes(long bytes) {
        if (bytes >= 1_048_576) return String.format("%.1f MB", bytes / 1_048_576.0);
        if (bytes >= 1024) return String.format("%.1f KB", bytes / 1024.0);
        return bytes + " B";
    }

    private void refreshTable() {
        String query = searchField.getText() != null ? searchField.getText().trim().toLowerCase(Locale.ROOT) : "";
        String selectedType = typeFilter.getValue();
        boolean onlySuspicious = suspiciousOnlyCheck.isSelected();

        List<NetworkEvent> recent = service.getRecentEvents(300);
        List<NetworkEvent> filtered = recent.stream()
                .filter(e -> !onlySuspicious || e.isSuspicious())
                .filter(e -> selectedType == null || "All Types".equals(selectedType) || e.getEventType().name().equals(selectedType))
                .filter(e -> query.isEmpty()
                        || e.getSourceIp().toLowerCase(Locale.ROOT).contains(query)
                        || e.getDestinationIp().toLowerCase(Locale.ROOT).contains(query)
                        || e.getSourceHost().toLowerCase(Locale.ROOT).contains(query)
                        || e.getDetails().toLowerCase(Locale.ROOT).contains(query))
                .toList();

        tableData.setAll(filtered);
        countLabel.setText(filtered.size() + " events");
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
