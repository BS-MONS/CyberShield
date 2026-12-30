package com.cybershield.controller;

import com.cybershield.model.DashboardSnapshot;
import com.cybershield.model.EventType;
import com.cybershield.model.NetworkEvent;
import com.cybershield.model.ThreatSeverity;
import com.cybershield.service.CyberShieldService;
import com.cybershield.util.CsvExporter;
import com.cybershield.util.ReportGeneratorService;
import com.cybershield.util.TimeUtils;
import javafx.beans.property.SimpleIntegerProperty;
import javafx.beans.property.SimpleLongProperty;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextField;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;

import java.nio.file.Path;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

public class EventExplorerController implements DashboardPage {

    public record FilterPreset(String query, String ipFilter, String typeFilter, String severityFilter, int minutesBack) {
    }

    private static final int PAGE_SIZE = 50;

    private final CyberShieldService service;
    private final VBox root;
    private final ObservableList<NetworkEvent> pageData = FXCollections.observableArrayList();
    private final Map<String, FilterPreset> savedPresets = new HashMap<>();

    private final TextField keywordField = new TextField();
    private final TextField ipField = new TextField();
    private final ComboBox<String> typeBox = new ComboBox<>();
    private final ComboBox<String> sevBox = new ComboBox<>();
    private final ComboBox<Integer> timeWindowBox = new ComboBox<>();
    private final ComboBox<String> presetBox = new ComboBox<>();
    private final Label pageInfoLabel = new Label("Page 1 / 1 (0 total)");

    private List<NetworkEvent> filteredCache = List.of();
    private int currentPage = 0;

    public EventExplorerController(CyberShieldService service) {
        this.service = service;
        savedPresets.put("High-Risk Threats", new FilterPreset("", "", "ALL", "HIGH", 60));
        savedPresets.put("Critical Events", new FilterPreset("", "", "ALL", "CRITICAL", 60));
        savedPresets.put("SSH Failures", new FilterPreset("", "", EventType.AUTH_FAILURE.name(), "ALL", 60));
        this.root = buildView();
    }

    @SuppressWarnings("unchecked")
    private VBox buildView() {
        VBox container = new VBox(14);
        container.setFillWidth(true);

        Label title = new Label("Advanced Event Explorer");
        title.getStyleClass().add("page-title");
        Label subtitle = new Label("Multi-filter Stream search, pagination, saved presets, and CSV/JSON log export");
        subtitle.getStyleClass().add("page-subtitle");

        keywordField.setPromptText("Keyword...");
        ipField.setPromptText("IP filter...");
        typeBox.getItems().add("ALL");
        for (EventType t : EventType.values()) typeBox.getItems().add(t.name());
        typeBox.getSelectionModel().selectFirst();

        sevBox.getItems().add("ALL");
        for (ThreatSeverity s : ThreatSeverity.values()) sevBox.getItems().add(s.name());
        sevBox.getSelectionModel().selectFirst();

        timeWindowBox.getItems().addAll(5, 15, 60, 1440);
        timeWindowBox.setValue(60);

        presetBox.getItems().addAll(savedPresets.keySet());
        presetBox.setPromptText("Saved Presets");
        presetBox.setOnAction(e -> applyPreset(presetBox.getValue()));

        Button applyBtn = new Button("Search");
        applyBtn.getStyleClass().add("btn-primary");
        applyBtn.setOnAction(e -> { currentPage = 0; applyFilters(); });

        Button savePresetBtn = new Button("Save Preset");
        savePresetBtn.getStyleClass().add("btn-secondary");
        savePresetBtn.setOnAction(e -> {
            String name = "Preset-" + (savedPresets.size() + 1);
            savedPresets.put(name, new FilterPreset(keywordField.getText(), ipField.getText(),
                    typeBox.getValue(), sevBox.getValue(), timeWindowBox.getValue()));
            presetBox.getItems().setAll(savedPresets.keySet());
            presetBox.setValue(name);
        });

        HBox filterRow1 = new HBox(10, keywordField, ipField, typeBox, sevBox, new Label("Mins:"), timeWindowBox, applyBtn);
        filterRow1.setAlignment(Pos.CENTER_LEFT);

        Button csvBtn = new Button("Export CSV");
        csvBtn.getStyleClass().add("btn-success");
        csvBtn.setOnAction(e -> exportCsv());

        Button jsonBtn = new Button("Export JSON");
        jsonBtn.getStyleClass().add("btn-secondary");
        jsonBtn.setOnAction(e -> exportJson());

        HBox filterRow2 = new HBox(10, presetBox, savePresetBtn, csvBtn, jsonBtn);
        filterRow2.setAlignment(Pos.CENTER_LEFT);

        VBox filterCard = new VBox(10, filterRow1, filterRow2);
        filterCard.getStyleClass().add("card");

        TableView<NetworkEvent> table = new TableView<>(pageData);
        VBox.setVgrow(table, Priority.ALWAYS);

        TableColumn<NetworkEvent, String> timeCol = new TableColumn<>("Timestamp");
        timeCol.setCellValueFactory(c -> new SimpleStringProperty(TimeUtils.formatFull(c.getValue().getTimestamp())));
        timeCol.setPrefWidth(145);
        TableColumn<NetworkEvent, String> srcCol = new TableColumn<>("Source IP");
        srcCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getSourceIp()));
        srcCol.setPrefWidth(120);
        TableColumn<NetworkEvent, String> dstCol = new TableColumn<>("Dest IP");
        dstCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getDestinationIp()));
        dstCol.setPrefWidth(120);
        TableColumn<NetworkEvent, String> typeCol = new TableColumn<>("Type");
        typeCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getEventType().name()));
        typeCol.setPrefWidth(145);
        TableColumn<NetworkEvent, Number> bytesCol = new TableColumn<>("Bytes");
        bytesCol.setCellValueFactory(c -> new SimpleLongProperty(c.getValue().getBytesTransferred()));
        bytesCol.setPrefWidth(85);
        TableColumn<NetworkEvent, Number> riskCol = new TableColumn<>("Risk");
        riskCol.setCellValueFactory(c -> new SimpleIntegerProperty(c.getValue().getRiskScore()));
        riskCol.setPrefWidth(65);
        TableColumn<NetworkEvent, String> detCol = new TableColumn<>("Details");
        detCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getDetails()));
        detCol.setPrefWidth(260);

        table.getColumns().addAll(timeCol, srcCol, dstCol, typeCol, bytesCol, riskCol, detCol);

        Button prevBtn = new Button("< Prev");
        prevBtn.getStyleClass().add("btn-secondary");
        prevBtn.setOnAction(e -> { if (currentPage > 0) { currentPage--; updatePage(); } });

        Button nextBtn = new Button("Next >");
        nextBtn.getStyleClass().add("btn-secondary");
        nextBtn.setOnAction(e -> { if ((currentPage + 1) * PAGE_SIZE < filteredCache.size()) { currentPage++; updatePage(); } });

        HBox pagination = new HBox(12, prevBtn, pageInfoLabel, nextBtn);
        pagination.setAlignment(Pos.CENTER_RIGHT);

        container.getChildren().addAll(new VBox(3, title, subtitle), filterCard, table, pagination);
        return container;
    }

    private void applyPreset(String name) {
        FilterPreset p = savedPresets.get(name);
        if (p == null) return;
        keywordField.setText(p.query());
        ipField.setText(p.ipFilter());
        typeBox.setValue(p.typeFilter());
        sevBox.setValue(p.severityFilter());
        timeWindowBox.setValue(p.minutesBack());
        currentPage = 0;
        applyFilters();
    }

    private void applyFilters() {
        String kw = keywordField.getText() != null ? keywordField.getText().trim().toLowerCase(Locale.ROOT) : "";
        String ip = ipField.getText() != null ? ipField.getText().trim().toLowerCase(Locale.ROOT) : "";
        String type = typeBox.getValue();
        String sev = sevBox.getValue();
        Instant cutoff = Instant.now().minusSeconds((long) timeWindowBox.getValue() * 60L);

        filteredCache = service.getAllBufferedEvents().stream()
                .filter(e -> !e.getTimestamp().isBefore(cutoff))
                .filter(e -> ip.isEmpty() || e.getSourceIp().toLowerCase(Locale.ROOT).contains(ip) || e.getDestinationIp().toLowerCase(Locale.ROOT).contains(ip))
                .filter(e -> type == null || "ALL".equals(type) || e.getEventType().name().equals(type))
                .filter(e -> sev == null || "ALL".equals(sev) || e.getSeverity().name().equals(sev))
                .filter(e -> kw.isEmpty() || e.getDetails().toLowerCase(Locale.ROOT).contains(kw) || e.getSourceHost().toLowerCase(Locale.ROOT).contains(kw))
                .toList();
        updatePage();
    }

    private void updatePage() {
        int totalPages = Math.max(1, (int) Math.ceil((double) filteredCache.size() / PAGE_SIZE));
        if (currentPage >= totalPages) currentPage = totalPages - 1;
        int from = currentPage * PAGE_SIZE;
        int to = Math.min(filteredCache.size(), from + PAGE_SIZE);
        pageData.setAll(filteredCache.subList(from, to));
        pageInfoLabel.setText(String.format("Page %d / %d (%,d matching events)", currentPage + 1, totalPages, filteredCache.size()));
    }

    private void exportCsv() {
        try {
            Path p = Path.of("explorer-export.csv");
            CsvExporter.exportEvents(p, filteredCache);
            new Alert(Alert.AlertType.INFORMATION, "Exported " + filteredCache.size() + " events to " + p.toAbsolutePath()).showAndWait();
        } catch (Exception ex) {
            new Alert(Alert.AlertType.ERROR, "CSV export failed: " + ex.getMessage()).showAndWait();
        }
    }

    private void exportJson() {
        try {
            Path p = Path.of("explorer-export.json");
            ReportGeneratorService.exportJsonEvents(p, filteredCache);
            new Alert(Alert.AlertType.INFORMATION, "Exported " + filteredCache.size() + " events to " + p.toAbsolutePath()).showAndWait();
        } catch (Exception ex) {
            new Alert(Alert.AlertType.ERROR, "JSON export failed: " + ex.getMessage()).showAndWait();
        }
    }

    @Override
    public Node getView() {
        return root;
    }

    @Override
    public void refresh(DashboardSnapshot snapshot) {
        applyFilters();
    }
}
