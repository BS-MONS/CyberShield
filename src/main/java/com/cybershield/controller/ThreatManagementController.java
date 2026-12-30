package com.cybershield.controller;

import com.cybershield.model.BlockedIpEntry;
import com.cybershield.model.DashboardSnapshot;
import com.cybershield.model.SecurityAlert;
import com.cybershield.model.ThreatSeverity;
import com.cybershield.service.CyberShieldService;
import com.cybershield.util.TimeUtils;
import com.cybershield.view.UiIcons;
import javafx.beans.property.SimpleBooleanProperty;
import javafx.beans.property.SimpleIntegerProperty;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.MenuButton;
import javafx.scene.control.MenuItem;
import javafx.scene.control.ProgressBar;
import javafx.scene.control.Separator;
import javafx.scene.control.Tab;
import javafx.scene.control.TabPane;
import javafx.scene.control.TableCell;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextField;
import javafx.scene.control.TextInputDialog;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;
import javafx.scene.paint.Color;
import javafx.scene.shape.Circle;

import java.nio.file.Path;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

public class ThreatManagementController implements DashboardPage {

    private final CyberShieldService service;
    private final HBox root;

    private final ObservableList<SecurityAlert> alertData = FXCollections.observableArrayList();
    private final ObservableList<BlockedIpEntry> blockedData = FXCollections.observableArrayList();
    private final Set<String> selectedIds = new HashSet<>();

    private final TextField searchField = new TextField();
    private final ComboBox<String> severityFilter = new ComboBox<>();
    private final ComboBox<String> threatTypeFilter = new ComboBox<>();
    private final ComboBox<String> statusFilter = new ComboBox<>();

    private final Label activeCountLbl = new Label("0");
    private final Label criticalCountLbl = new Label("0");
    private final Label investigatingCountLbl = new Label("0");
    private final Label blockedCountLbl = new Label("0");
    private final Label actionFeedbackLbl = new Label();

    private Tab allTab;
    private Tab activeTab;
    private Tab investigatingTab;
    private Tab containedTab;
    private Tab blockedTab;
    private String activeTabKey = "ALL";

    private VBox inspectorPanel;
    private Label inspTitle = new Label("No threat selected");
    private Label inspMeta = new Label();
    private Label inspIp = new Label();
    private Label inspRisk = new Label();
    private Label inspEvidence = new Label();
    private Label inspRecommendation = new Label();
    private Button inspActionBtn = new Button("Block IP");
    private SecurityAlert inspectedAlert;

    public ThreatManagementController(CyberShieldService service) {
        this.service = service;
        this.root = buildView();
    }

    @SuppressWarnings("unchecked")
    private HBox buildView() {
        VBox mainColumn = new VBox(16);
        mainColumn.setFillWidth(true);
        HBox.setHgrow(mainColumn, Priority.ALWAYS);

        Label title = new Label("Threats");
        title.getStyleClass().add("page-title");
        Label subtitle = new Label("Monitor, investigate and respond to detected security threats.");
        subtitle.getStyleClass().add("page-subtitle");
        VBox titleBlock = new VBox(3, title, subtitle);

        Button exportBtn = new Button("Export");
        exportBtn.getStyleClass().add("btn-secondary");
        exportBtn.setOnAction(e -> exportThreats());

        Button blockIpBtn = new Button("Block IP");
        blockIpBtn.getStyleClass().add("btn-primary");
        blockIpBtn.setOnAction(e -> openManualBlockDialog());

        MenuButton moreMenu = new MenuButton("More actions");
        moreMenu.getStyleClass().add("btn-secondary");
        MenuItem clearSelItem = new MenuItem("Clear selection");
        clearSelItem.setOnAction(e -> {
            selectedIds.clear();
            refreshData();
        });
        MenuItem unblockAllItem = new MenuItem("Unblock all IPs");
        unblockAllItem.setOnAction(e -> {
            for (BlockedIpEntry b : List.copyOf(service.getBlockedIps())) {
                service.unblockIp(b.getIpAddress());
            }
            refreshData();
        });
        moreMenu.getItems().addAll(clearSelItem, unblockAllItem);

        Region headerSpacer = new Region();
        HBox.setHgrow(headerSpacer, Priority.ALWAYS);
        HBox pageHeader = new HBox(10, titleBlock, headerSpacer, exportBtn, blockIpBtn, moreMenu);
        pageHeader.setAlignment(Pos.CENTER_LEFT);

        HBox summaryStrip = new HBox();
        summaryStrip.getStyleClass().add("summary-strip");
        summaryStrip.getChildren().addAll(
                summaryCell("Active threats", activeCountLbl, "#D4A45A", false),
                summaryCell("Critical threats", criticalCountLbl, "#E16C75", false),
                summaryCell("Under investigation", investigatingCountLbl, "#6885E8", false),
                summaryCell("Blocked IPs", blockedCountLbl, "#4DAA87", true)
        );
        for (Node n : summaryStrip.getChildren()) {
            HBox.setHgrow(n, Priority.ALWAYS);
        }

        allTab = new Tab("All threats (0)");
        activeTab = new Tab("Active (0)");
        investigatingTab = new Tab("Investigating (0)");
        containedTab = new Tab("Contained (0)");
        blockedTab = new Tab("Blocked IPs (0)");

        TabPane tabs = new TabPane(allTab, activeTab, investigatingTab, containedTab, blockedTab);
        tabs.setTabClosingPolicy(TabPane.TabClosingPolicy.UNAVAILABLE);
        VBox.setVgrow(tabs, Priority.ALWAYS);

        TableView<SecurityAlert> threatTable = buildThreatTable();
        TableView<BlockedIpEntry> blockedTable = buildBlockedTable();

        searchField.setPromptText("Search threats, IPs, evidence...");
        searchField.setPrefWidth(230);
        severityFilter.getItems().addAll("All severities", "CRITICAL", "HIGH", "MEDIUM", "LOW");
        severityFilter.getSelectionModel().selectFirst();
        threatTypeFilter.getItems().addAll("All types", "Brute Force", "Abnormal Traffic", "Port Scan", "AI Anomaly");
        threatTypeFilter.getSelectionModel().selectFirst();
        statusFilter.getItems().addAll("All statuses", "Active", "Contained");
        statusFilter.getSelectionModel().selectFirst();

        Button clearFiltersBtn = new Button("Clear filters");
        clearFiltersBtn.getStyleClass().add("btn-subtle");
        clearFiltersBtn.setOnAction(e -> {
            searchField.clear();
            severityFilter.getSelectionModel().selectFirst();
            threatTypeFilter.getSelectionModel().selectFirst();
            statusFilter.getSelectionModel().selectFirst();
            refreshData();
        });

        actionFeedbackLbl.getStyleClass().add("secondary-label");
        Region filterSpacer = new Region();
        HBox.setHgrow(filterSpacer, Priority.ALWAYS);
        HBox filterBar = new HBox(8, searchField, severityFilter, threatTypeFilter, statusFilter, clearFiltersBtn, filterSpacer, actionFeedbackLbl);
        filterBar.setAlignment(Pos.CENTER_LEFT);

        VBox threatContent = new VBox(12, filterBar, threatTable);
        VBox.setVgrow(threatTable, Priority.ALWAYS);

        allTab.setContent(threatContent);
        tabs.getSelectionModel().selectedItemProperty().addListener((obs, o, sel) -> {
            if (sel == blockedTab) {
                activeTabKey = "BLOCKED";
                blockedTab.setContent(blockedTable);
            } else {
                activeTabKey = sel == activeTab ? "ACTIVE"
                        : sel == investigatingTab ? "INVESTIGATING"
                        : sel == containedTab ? "CONTAINED" : "ALL";
                sel.setContent(threatContent);
            }
            refreshData();
        });

        searchField.textProperty().addListener((o, ov, nv) -> refreshData());
        severityFilter.valueProperty().addListener((o, ov, nv) -> refreshData());
        threatTypeFilter.valueProperty().addListener((o, ov, nv) -> refreshData());
        statusFilter.valueProperty().addListener((o, ov, nv) -> refreshData());

        mainColumn.getChildren().addAll(pageHeader, summaryStrip, tabs);

        inspectorPanel = buildInspector();
        inspectorPanel.setVisible(false);
        inspectorPanel.setManaged(false);

        HBox layout = new HBox(0, mainColumn, inspectorPanel);
        layout.setFillHeight(true);
        return layout;
    }

    private VBox summaryCell(String label, Label valueLabel, String dotColor, boolean last) {
        Circle dot = new Circle(4, Color.web(dotColor));
        Label lbl = new Label(label);
        lbl.getStyleClass().add("kpi-title");
        HBox top = new HBox(6, dot, lbl);
        top.setAlignment(Pos.CENTER_LEFT);

        valueLabel.setStyle("-fx-font-size: 20px; -fx-font-weight: 600;");
        VBox cell = new VBox(4, top, valueLabel);
        cell.getStyleClass().add(last ? "metric-cell-last" : "metric-cell");
        return cell;
    }

    @SuppressWarnings("unchecked")
    private TableView<SecurityAlert> buildThreatTable() {
        TableView<SecurityAlert> table = new TableView<>(alertData);
        table.setPlaceholder(new Label("No threats match the current filters."));

        TableColumn<SecurityAlert, Boolean> checkCol = new TableColumn<>("");
        checkCol.setPrefWidth(38);
        checkCol.setCellValueFactory(c -> new SimpleBooleanProperty(selectedIds.contains(c.getValue().getId())));
        checkCol.setCellFactory(col -> new TableCell<>() {
            private final CheckBox cb = new CheckBox();
            @Override
            protected void updateItem(Boolean item, boolean empty) {
                super.updateItem(item, empty);
                if (empty || getTableRow() == null || getTableRow().getItem() == null) {
                    setGraphic(null);
                } else {
                    SecurityAlert al = getTableRow().getItem();
                    cb.setSelected(selectedIds.contains(al.getId()));
                    cb.setOnAction(e -> {
                        if (cb.isSelected()) selectedIds.add(al.getId());
                        else selectedIds.remove(al.getId());
                    });
                    setGraphic(cb);
                }
            }
        });

        TableColumn<SecurityAlert, String> nameCol = new TableColumn<>("Threat");
        nameCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getThreatType()));
        nameCol.setPrefWidth(210);

        TableColumn<SecurityAlert, String> sevCol = new TableColumn<>("Severity");
        sevCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getSeverity().name()));
        sevCol.setPrefWidth(110);
        sevCol.setCellFactory(col -> new TableCell<>() {
            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                if (empty || item == null) {
                    setGraphic(null);
                    setText(null);
                } else {
                    String color = switch (item) {
                        case "CRITICAL", "HIGH" -> "#E16C75";
                        case "MEDIUM" -> "#D4A45A";
                        default -> "#4DAA87";
                    };
                    Circle dot = new Circle(4, Color.web(color));
                    Label txt = new Label(item.charAt(0) + item.substring(1).toLowerCase(Locale.ROOT));
                    HBox box = new HBox(7, dot, txt);
                    box.setAlignment(Pos.CENTER_LEFT);
                    setGraphic(box);
                    setText(null);
                }
            }
        });

        TableColumn<SecurityAlert, String> ipCol = new TableColumn<>("Source IP");
        ipCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getSourceIp()));
        ipCol.setPrefWidth(130);
        ipCol.setCellFactory(col -> monoCell());

        TableColumn<SecurityAlert, Number> riskCol = new TableColumn<>("Risk score");
        riskCol.setCellValueFactory(c -> new SimpleIntegerProperty(c.getValue().getRiskScore()));
        riskCol.setPrefWidth(135);
        riskCol.setCellFactory(col -> new TableCell<>() {
            private final ProgressBar bar = new ProgressBar();
            private final Label val = new Label();
            private final HBox box = new HBox(8, val, bar);
            {
                bar.setPrefWidth(64);
                bar.setPrefHeight(6);
                val.getStyleClass().add("mono-text");
                val.setMinWidth(26);
                box.setAlignment(Pos.CENTER_LEFT);
            }
            @Override
            protected void updateItem(Number item, boolean empty) {
                super.updateItem(item, empty);
                if (empty || item == null) {
                    setGraphic(null);
                } else {
                    int score = item.intValue();
                    val.setText(String.valueOf(score));
                    bar.setProgress(score / 100.0);
                    setGraphic(box);
                }
            }
        });

        TableColumn<SecurityAlert, String> timeCol = new TableColumn<>("Detected");
        timeCol.setCellValueFactory(c -> new SimpleStringProperty(TimeUtils.formatShort(c.getValue().getTimestamp())));
        timeCol.setPrefWidth(115);
        timeCol.setCellFactory(col -> monoCell());

        TableColumn<SecurityAlert, String> statusCol = new TableColumn<>("Status");
        statusCol.setCellValueFactory(c -> new SimpleStringProperty(
                service.isIpBlocked(c.getValue().getSourceIp()) ? "Contained" : "Active"));
        statusCol.setPrefWidth(100);

        TableColumn<SecurityAlert, String> actionsCol = new TableColumn<>("Actions");
        actionsCol.setPrefWidth(80);
        actionsCol.setCellFactory(col -> new TableCell<>() {
            private final MenuButton menu = new MenuButton("...");
            {
                menu.getStyleClass().add("btn-subtle");
            }
            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                if (empty || getTableRow() == null || getTableRow().getItem() == null) {
                    setGraphic(null);
                } else {
                    SecurityAlert alert = getTableRow().getItem();
                    boolean blocked = service.isIpBlocked(alert.getSourceIp());
                    MenuItem inspectItem = new MenuItem("Inspect threat");
                    inspectItem.setOnAction(e -> openInspector(alert));
                    MenuItem toggleBlock = new MenuItem(blocked ? "Unblock IP" : "Block IP");
                    toggleBlock.setOnAction(e -> {
                        if (blocked) service.unblockIp(alert.getSourceIp());
                        else service.blockIp(alert.getSourceIp(), alert.getThreatType(), alert.getRiskScore());
                        refreshData();
                    });
                    menu.getItems().setAll(inspectItem, toggleBlock);
                    setGraphic(menu);
                }
            }
        });

        table.getColumns().addAll(checkCol, nameCol, sevCol, ipCol, riskCol, timeCol, statusCol, actionsCol);
        table.getSelectionModel().selectedItemProperty().addListener((obs, o, sel) -> {
            if (sel != null) {
                openInspector(sel);
            }
        });
        return table;
    }

    private TableCell<SecurityAlert, String> monoCell() {
        return new TableCell<>() {
            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                setText(empty ? null : item);
                if (!empty) getStyleClass().add("mono-text");
            }
        };
    }

    @SuppressWarnings("unchecked")
    private TableView<BlockedIpEntry> buildBlockedTable() {
        TableView<BlockedIpEntry> table = new TableView<>(blockedData);
        table.setPlaceholder(new Label("No IP addresses are currently blocked."));

        TableColumn<BlockedIpEntry, String> ipCol = new TableColumn<>("IP Address");
        ipCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getIpAddress()));
        ipCol.setPrefWidth(140);

        TableColumn<BlockedIpEntry, String> reasonCol = new TableColumn<>("Reason");
        reasonCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getReason()));
        reasonCol.setPrefWidth(280);

        TableColumn<BlockedIpEntry, String> modeCol = new TableColumn<>("Mode");
        modeCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().isAutoBlocked() ? "Automatic" : "Manual"));
        modeCol.setPrefWidth(100);

        TableColumn<BlockedIpEntry, String> expCol = new TableColumn<>("Expires");
        expCol.setCellValueFactory(c -> new SimpleStringProperty(
                c.getValue().getExpiresAt() != null ? TimeUtils.formatFull(c.getValue().getExpiresAt()) : "Permanent"));
        expCol.setPrefWidth(160);

        TableColumn<BlockedIpEntry, String> actCol = new TableColumn<>("Action");
        actCol.setPrefWidth(110);
        actCol.setCellFactory(col -> new TableCell<>() {
            private final Button btn = new Button("Unblock");
            { btn.getStyleClass().add("btn-secondary"); }
            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                if (empty || getTableRow() == null || getTableRow().getItem() == null) {
                    setGraphic(null);
                } else {
                    BlockedIpEntry entry = getTableRow().getItem();
                    btn.setOnAction(e -> {
                        service.unblockIp(entry.getIpAddress());
                        refreshData();
                    });
                    setGraphic(btn);
                }
            }
        });

        table.getColumns().addAll(ipCol, reasonCol, modeCol, expCol, actCol);
        return table;
    }

    private VBox buildInspector() {
        Button closeBtn = new Button();
        closeBtn.setGraphic(UiIcons.close());
        closeBtn.getStyleClass().add("icon-btn");
        closeBtn.setOnAction(e -> {
            inspectorPanel.setVisible(false);
            inspectorPanel.setManaged(false);
        });

        Label headerLbl = new Label("Threat Inspector");
        headerLbl.getStyleClass().add("section-title");
        Region sp = new Region();
        HBox.setHgrow(sp, Priority.ALWAYS);
        HBox top = new HBox(8, headerLbl, sp, closeBtn);
        top.setAlignment(Pos.CENTER_LEFT);

        inspTitle.setStyle("-fx-font-size: 15px; -fx-font-weight: 600;");
        inspTitle.setWrapText(true);
        inspMeta.getStyleClass().add("secondary-label");
        inspIp.getStyleClass().add("mono-text");
        inspRisk.getStyleClass().add("mono-text");
        inspEvidence.setWrapText(true);
        inspEvidence.getStyleClass().add("secondary-label");
        inspRecommendation.setWrapText(true);
        inspRecommendation.getStyleClass().add("secondary-label");

        inspActionBtn.setMaxWidth(Double.MAX_VALUE);
        inspActionBtn.setOnAction(e -> {
            if (inspectedAlert != null) {
                String ip = inspectedAlert.getSourceIp();
                if (service.isIpBlocked(ip)) service.unblockIp(ip);
                else service.blockIp(ip, inspectedAlert.getThreatType(), inspectedAlert.getRiskScore());
                openInspector(inspectedAlert);
                refreshData();
            }
        });

        VBox box = new VBox(12,
                top,
                new Separator(),
                inspTitle,
                inspMeta,
                new Separator(),
                fieldBlock("Source IP", inspIp),
                fieldBlock("Risk Score", inspRisk),
                fieldBlock("Detection Evidence", inspEvidence),
                fieldBlock("Recommended Response", inspRecommendation),
                new Separator(),
                inspActionBtn
        );
        box.getStyleClass().add("inspector-panel");
        VBox.setMargin(box, new Insets(0));
        return box;
    }

    private VBox fieldBlock(String label, Label value) {
        Label k = new Label(label);
        k.getStyleClass().add("muted-label");
        return new VBox(3, k, value);
    }

    private void openInspector(SecurityAlert alert) {
        this.inspectedAlert = alert;
        boolean blocked = service.isIpBlocked(alert.getSourceIp());
        inspTitle.setText(alert.getThreatType());
        inspMeta.setText(alert.getSeverity().name() + "  •  " + (blocked ? "Contained" : "Active")
                + "  •  " + TimeUtils.formatFull(alert.getTimestamp()));
        inspIp.setText(alert.getSourceIp() + " (" + alert.getRelatedEventCount() + " related events)");
        inspRisk.setText(alert.getRiskScore() + " / 100");
        inspEvidence.setText(alert.getDescription());
        inspRecommendation.setText(blocked
                ? "IP is currently contained in simulated firewall. Monitor for recurrence or unblock after verification."
                : "Isolate source IP if suspicious activity persists across multiple time windows.");
        inspActionBtn.setText(blocked ? "Unblock IP" : "Block IP");
        inspActionBtn.getStyleClass().setAll(blocked ? "btn-secondary" : "btn-danger");

        inspectorPanel.setVisible(true);
        inspectorPanel.setManaged(true);
    }

    private void openManualBlockDialog() {
        TextInputDialog dlg = new TextInputDialog();
        dlg.setTitle("Block IP Address");
        dlg.setHeaderText("Manual IP Containment");
        dlg.setContentText("Enter simulated IP address:");
        dlg.showAndWait().ifPresent(ip -> {
            String trimmed = ip.trim();
            if (!trimmed.isEmpty()) {
                service.blockIp(trimmed, "Manual analyst containment", 85);
                actionFeedbackLbl.setText("Blocked " + trimmed);
                refreshData();
            }
        });
    }

    private void exportThreats() {
        try {
            Path eventsOut = Path.of(System.getProperty("user.home"), "cybershield-events.csv");
            Path alertsOut = Path.of(System.getProperty("user.home"), "cybershield-threats.csv");
            service.exportCsvReport(eventsOut, alertsOut);
            actionFeedbackLbl.setText("Exported to " + alertsOut.getFileName());
        } catch (Exception ex) {
            actionFeedbackLbl.setText("Export failed: " + ex.getMessage());
        }
    }

    private void refreshData() {
        List<SecurityAlert> allAlerts = service.getAlerts();
        List<BlockedIpEntry> blocked = service.getBlockedIps();

        long active = allAlerts.stream().filter(a -> !service.isIpBlocked(a.getSourceIp())).count();
        long critical = allAlerts.stream().filter(a -> a.getSeverity() == ThreatSeverity.CRITICAL).count();
        long investigating = allAlerts.stream().filter(a -> a.getSeverity() == ThreatSeverity.HIGH && !service.isIpBlocked(a.getSourceIp())).count();
        long contained = allAlerts.stream().filter(a -> service.isIpBlocked(a.getSourceIp())).count();

        activeCountLbl.setText(String.valueOf(active));
        criticalCountLbl.setText(String.valueOf(critical));
        investigatingCountLbl.setText(String.valueOf(investigating));
        blockedCountLbl.setText(String.valueOf(blocked.size()));

        allTab.setText("All threats (" + allAlerts.size() + ")");
        activeTab.setText("Active (" + active + ")");
        investigatingTab.setText("Investigating (" + investigating + ")");
        containedTab.setText("Contained (" + contained + ")");
        blockedTab.setText("Blocked IPs (" + blocked.size() + ")");

        String query = searchField.getText() != null ? searchField.getText().trim().toLowerCase(Locale.ROOT) : "";
        String sev = severityFilter.getValue();
        String type = threatTypeFilter.getValue();
        String status = statusFilter.getValue();

        List<SecurityAlert> filtered = allAlerts.stream()
                .filter(a -> switch (activeTabKey) {
                    case "ACTIVE" -> !service.isIpBlocked(a.getSourceIp());
                    case "INVESTIGATING" -> a.getSeverity() == ThreatSeverity.HIGH && !service.isIpBlocked(a.getSourceIp());
                    case "CONTAINED" -> service.isIpBlocked(a.getSourceIp());
                    default -> true;
                })
                .filter(a -> sev == null || "All severities".equals(sev) || a.getSeverity().name().equals(sev))
                .filter(a -> type == null || "All types".equals(type) || a.getThreatType().toLowerCase(Locale.ROOT).contains(type.toLowerCase(Locale.ROOT)))
                .filter(a -> status == null || "All statuses".equals(status)
                        || ("Contained".equals(status) && service.isIpBlocked(a.getSourceIp()))
                        || ("Active".equals(status) && !service.isIpBlocked(a.getSourceIp())))
                .filter(a -> query.isEmpty()
                        || a.getThreatType().toLowerCase(Locale.ROOT).contains(query)
                        || a.getSourceIp().toLowerCase(Locale.ROOT).contains(query)
                        || a.getDescription().toLowerCase(Locale.ROOT).contains(query))
                .limit(250)
                .toList();

        alertData.setAll(filtered);
        blockedData.setAll(blocked);
    }

    @Override
    public Node getView() {
        return root;
    }

    @Override
    public void refresh(DashboardSnapshot snapshot) {
        refreshData();
    }
}
