package com.cybershield.controller;

import com.cybershield.model.DashboardSnapshot;
import com.cybershield.model.SecurityAlert;
import com.cybershield.model.SystemMetricsSnapshot;
import com.cybershield.model.TopologyNode;
import com.cybershield.service.CyberShieldService;
import com.cybershield.util.TimeUtils;
import com.cybershield.view.UiIcons;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.chart.AreaChart;
import javafx.scene.chart.CategoryAxis;
import javafx.scene.chart.NumberAxis;
import javafx.scene.chart.XYChart;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.TextField;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;
import javafx.scene.paint.Color;
import javafx.scene.shape.Circle;

import java.time.Instant;
import java.util.List;

public class OverviewController implements DashboardPage {

    private final CyberShieldService service;
    private final HBox root;

    private final Label rateBadgeLbl = new Label("0.0/s");
    private final Label pillEventsLbl = new Label("0 ev");
    private final Label pillThreatsLbl = new Label("0 thr");
    private final Label pillBlockedLbl = new Label("0 blk");
    private final Label pillThreadsLbl = new Label("0 thr");

    private final Label simStateLbl = new Label("Stopped");
    private final Label queueLbl = new Label("Queue: 0 / 15000");

    private final Label blueValueLbl = new Label("0");
    private final Label blueSubLbl = new Label("0.0 events/sec");
    private final Label purpleValueLbl = new Label("0");
    private final Label purpleSubLbl = new Label("CPU: 0.0% • Avg 0 us");
    private final Label coralValueLbl = new Label("0");
    private final Label coralSubLbl = new Label("0 blocked IPs");

    private final Label heroEventsLbl = new Label("0");
    private final Label heroRateLbl = new Label("0.0/s");

    private final GridPane hostGrid = new GridPane();
    private final VBox statRowsBox = new VBox(10);
    private final VBox feedBox = new VBox(10);

    private final XYChart.Series<String, Number> totalSeries = new XYChart.Series<>();
    private final XYChart.Series<String, Number> suspiciousSeries = new XYChart.Series<>();

    private long prevTotalEvents = 0;
    private long prevSuspiciousEvents = 0;

    public OverviewController(CyberShieldService service) {
        this.service = service;
        this.root = buildView();
    }

    private HBox buildView() {
        VBox leftRail = buildLeftRail();
        VBox centerCol = buildCenterColumn();
        VBox rightFeed = buildRightFeed();

        HBox.setHgrow(centerCol, Priority.ALWAYS);

        HBox layout = new HBox(0, leftRail, centerCol, rightFeed);
        layout.setFillHeight(true);
        return layout;
    }

    private VBox buildLeftRail() {
        VBox rail = new VBox(14);
        rail.getStyleClass().add("left-rail");
        rail.setPrefWidth(275);
        rail.setMinWidth(255);
        rail.setMaxWidth(295);

        CategoryAxis xAxis = new CategoryAxis();
        xAxis.setTickLabelsVisible(false);
        xAxis.setTickMarkVisible(false);
        NumberAxis yAxis = new NumberAxis();
        yAxis.setTickMarkVisible(false);
        AreaChart<String, Number> miniChart = new AreaChart<>(xAxis, yAxis);
        miniChart.setAnimated(false);
        miniChart.setCreateSymbols(false);
        miniChart.setLegendVisible(false);
        miniChart.setPrefHeight(135);
        totalSeries.setName("Traffic");
        suspiciousSeries.setName("Threats");
        miniChart.getData().addAll(totalSeries, suspiciousSeries);

        rateBadgeLbl.setStyle("-fx-font-size: 16px; -fx-font-weight: 700; -fx-text-fill: #FFFFFF;");
        Region sp = new Region();
        HBox.setHgrow(sp, Priority.ALWAYS);
        HBox chartTop = new HBox(new Label("Live Rate"), sp, rateBadgeLbl);
        chartTop.setAlignment(Pos.CENTER_LEFT);
        VBox chartCard = new VBox(6, chartTop, miniChart);
        chartCard.getStyleClass().add("card");

        pillEventsLbl.getStyleClass().add("pill-badge-blue");
        pillThreatsLbl.getStyleClass().add("pill-badge-orange");
        pillBlockedLbl.getStyleClass().add("pill-badge-purple");
        pillThreadsLbl.getStyleClass().add("pill-badge-green");
        HBox pillsRow = new HBox(6, pillEventsLbl, pillThreatsLbl, pillBlockedLbl, pillThreadsLbl);
        pillsRow.setAlignment(Pos.CENTER_LEFT);

        Button startBtn = new Button("Start");
        startBtn.getStyleClass().add("btn-primary");
        startBtn.setOnAction(e -> service.startSimulation());
        Button pauseBtn = new Button("Pause");
        pauseBtn.getStyleClass().add("btn-secondary");
        pauseBtn.setOnAction(e -> service.pauseSimulation());
        Button stopBtn = new Button("Stop");
        stopBtn.getStyleClass().add("btn-danger");
        stopBtn.setOnAction(e -> service.stopSimulation());

        simStateLbl.setStyle("-fx-font-size: 14px; -fx-font-weight: 700; -fx-text-fill: #FFFFFF;");
        queueLbl.getStyleClass().add("secondary-label");
        HBox simBtns = new HBox(6, startBtn, pauseBtn, stopBtn);
        VBox simCard = new VBox(8, new Label("Engine Control"), simStateLbl, queueLbl, simBtns);
        simCard.getStyleClass().add("card");

        Label hostsTitle = new Label("Monitored Hosts");
        hostsTitle.getStyleClass().add("section-title");
        hostGrid.setHgap(10);
        hostGrid.setVgap(10);

        rail.getChildren().addAll(chartCard, pillsRow, simCard, hostsTitle, hostGrid);
        return rail;
    }

    private VBox buildCenterColumn() {
        VBox center = new VBox(18);
        center.setPadding(new Insets(18, 22, 22, 22));
        center.setFillWidth(true);

        Label heroTitle = new Label("CyberShield");
        heroTitle.getStyleClass().add("page-title");
        Label heroSub = new Label("Real-time threat detection & concurrent engine");
        heroSub.getStyleClass().add("page-subtitle");

        heroEventsLbl.setStyle("-fx-font-size: 22px; -fx-font-weight: 700; -fx-text-fill: #FFFFFF;");
        heroRateLbl.getStyleClass().add("pill-badge-blue");
        Button burstBtn = new Button("Inject 10k");
        burstBtn.getStyleClass().add("btn-primary");
        burstBtn.setOnAction(e -> service.generateBurstEvents(10_000));

        Region sp = new Region();
        HBox.setHgrow(sp, Priority.ALWAYS);
        HBox heroBar = new HBox(14,
                UiIcons.brandMark(32),
                new VBox(2, heroTitle, heroSub),
                sp,
                new VBox(2, new Label("Events"), heroEventsLbl),
                heroRateLbl,
                burstBtn);
        heroBar.setAlignment(Pos.CENTER_LEFT);
        heroBar.getStyleClass().add("card");

        VBox blueCard = featureCard("Network Traffic", blueValueLbl, blueSubLbl, "feature-card-blue");
        VBox purpleCard = featureCard("AI & Detection", purpleValueLbl, purpleSubLbl, "feature-card-purple");
        VBox coralCard = featureCard("Active Threats", coralValueLbl, coralSubLbl, "feature-card-coral");
        HBox featureRow = new HBox(14, blueCard, purpleCard, coralCard);
        for (Node n : featureRow.getChildren()) {
            HBox.setHgrow(n, Priority.ALWAYS);
        }

        Label statTitle = new Label("Recent Threat Activity");
        statTitle.getStyleClass().add("section-title");

        ScrollPane rowsScroll = new ScrollPane(statRowsBox);
        rowsScroll.setFitToWidth(true);
        rowsScroll.setHbarPolicy(ScrollPane.ScrollBarPolicy.NEVER);
        VBox.setVgrow(rowsScroll, Priority.ALWAYS);

        center.getChildren().addAll(heroBar, featureRow, statTitle, rowsScroll);
        return center;
    }

    private VBox featureCard(String title, Label valueLbl, Label subLbl, String styleClass) {
        Label t = new Label(title);
        t.getStyleClass().add("feature-card-title");
        valueLbl.getStyleClass().add("feature-card-value");
        subLbl.getStyleClass().add("feature-card-sub");
        VBox card = new VBox(8, t, valueLbl, subLbl);
        card.getStyleClass().add(styleClass);
        return card;
    }

    private VBox buildRightFeed() {
        VBox right = new VBox(12);
        right.getStyleClass().add("right-feed");
        right.setPrefWidth(285);
        right.setMinWidth(260);
        right.setMaxWidth(310);

        Label title = new Label("Security Feed");
        title.getStyleClass().add("section-title");

        ScrollPane feedScroll = new ScrollPane(feedBox);
        feedScroll.setFitToWidth(true);
        feedScroll.setHbarPolicy(ScrollPane.ScrollBarPolicy.NEVER);
        VBox.setVgrow(feedScroll, Priority.ALWAYS);

        TextField askField = new TextField();
        askField.setPromptText("Ask security assistant...");
        Button askBtn = new Button("Ask");
        askBtn.getStyleClass().add("btn-primary");
        Runnable submitAsk = () -> {
            String q = askField.getText().trim();
            if (!q.isEmpty()) {
                String ans = service.askAssistant(q);
                VBox msg = new VBox(4,
                        new Label("Assistant"),
                        wrapSecondary(ans));
                msg.getStyleClass().add("mini-card");
                feedBox.getChildren().add(0, msg);
                askField.clear();
            }
        };
        askBtn.setOnAction(e -> submitAsk.run());
        askField.setOnAction(e -> submitAsk.run());

        HBox askBar = new HBox(8, askField, askBtn);
        HBox.setHgrow(askField, Priority.ALWAYS);

        right.getChildren().addAll(title, feedScroll, askBar);
        return right;
    }

    private Label wrapSecondary(String text) {
        Label l = new Label(text);
        l.getStyleClass().add("secondary-label");
        l.setWrapText(true);
        return l;
    }

    @Override
    public Node getView() {
        return root;
    }

    @Override
    public void refresh(DashboardSnapshot snapshot) {
        rateBadgeLbl.setText(String.format("%.0f/s", snapshot.eventsPerSecond()));
        pillEventsLbl.setText(formatCompact(snapshot.totalEvents()) + " ev");
        pillThreatsLbl.setText(snapshot.detectedThreats() + " thr");
        pillBlockedLbl.setText(snapshot.blockedIpCount() + " blk");
        pillThreadsLbl.setText(snapshot.activeThreads() + " thr");

        simStateLbl.setText(snapshot.simulationState().getDisplayName());
        queueLbl.setText("Queue: " + snapshot.queueSize() + " / " + snapshot.queueCapacity());

        heroEventsLbl.setText(String.format("%,d", snapshot.totalEvents()));
        heroRateLbl.setText(String.format("%.1f/s", snapshot.eventsPerSecond()));

        SystemMetricsSnapshot sys = service.captureSystemMetrics();
        blueValueLbl.setText(formatCompact(snapshot.totalEvents()));
        blueSubLbl.setText(String.format("%.1f events/sec", snapshot.eventsPerSecond()));
        purpleValueLbl.setText(String.format("%,d", snapshot.suspiciousEvents()));
        purpleSubLbl.setText(String.format("CPU %.0f%% • %.0f us", sys.cpuLoadPercent(), sys.avgProcessingLatencyMicros()));
        coralValueLbl.setText(String.format("%,d", snapshot.detectedThreats()));
        coralSubLbl.setText(snapshot.blockedIpCount() + " blocked IPs");

        long deltaTotal = Math.max(0, snapshot.totalEvents() - prevTotalEvents);
        long deltaSuspicious = Math.max(0, snapshot.suspiciousEvents() - prevSuspiciousEvents);
        prevTotalEvents = snapshot.totalEvents();
        prevSuspiciousEvents = snapshot.suspiciousEvents();

        String timeLabel = TimeUtils.formatShort(Instant.now()).substring(0, 8);
        totalSeries.getData().add(new XYChart.Data<>(timeLabel, deltaTotal));
        suspiciousSeries.getData().add(new XYChart.Data<>(timeLabel, deltaSuspicious));
        if (totalSeries.getData().size() > 16) {
            totalSeries.getData().remove(0);
            suspiciousSeries.getData().remove(0);
        }

        List<TopologyNode> nodes = service.getTopologyNodes();
        hostGrid.getChildren().clear();
        int maxHosts = Math.min(4, nodes.size());
        for (int i = 0; i < maxHosts; i++) {
            TopologyNode n = nodes.get(i);
            Circle dot = new Circle(4, Color.web(n.blocked() ? "#FF6B7A" : "#10B981"));
            Label name = new Label(n.label());
            name.setStyle("-fx-font-weight: 600; -fx-font-size: 12px;");
            Label ip = new Label(n.ipAddress());
            ip.getStyleClass().add("mono-text");
            Label ev = new Label(n.eventCount() + " ev");
            ev.getStyleClass().add("muted-label");
            HBox top = new HBox(6, dot, name);
            top.setAlignment(Pos.CENTER_LEFT);
            VBox tile = new VBox(4, top, ip, ev);
            tile.getStyleClass().add("mini-card");
            tile.setPrefWidth(118);
            hostGrid.add(tile, i % 2, i / 2);
        }

        List<SecurityAlert> alerts = service.getAlerts();
        statRowsBox.getChildren().clear();
        int maxRows = Math.min(6, alerts.size());
        if (maxRows == 0) {
            Label empty = new Label("Start simulation or click Inject 10k to view live threat activity.");
            empty.getStyleClass().add("secondary-label");
            statRowsBox.getChildren().add(empty);
        } else {
            for (int i = 0; i < maxRows; i++) {
                SecurityAlert al = alerts.get(i);
                Circle dot = new Circle(5, Color.web(al.getRiskScore() >= 80 ? "#FF6B7A" : "#F59E0B"));
                Label threat = new Label(al.getThreatType());
                threat.setStyle("-fx-font-weight: 600;");
                Label ip = new Label(al.getSourceIp());
                ip.getStyleClass().add("mono-text");
                Label riskPill = new Label("Risk " + al.getRiskScore());
                riskPill.getStyleClass().add(al.getRiskScore() >= 80 ? "pill-badge-orange" : "pill-badge-blue");

                boolean blocked = service.isIpBlocked(al.getSourceIp());
                Button actBtn = new Button(blocked ? "Unblock" : "Block");
                actBtn.getStyleClass().add(blocked ? "btn-secondary" : "btn-danger");
                actBtn.setOnAction(e -> {
                    if (service.isIpBlocked(al.getSourceIp())) service.unblockIp(al.getSourceIp());
                    else service.blockIp(al.getSourceIp(), al.getThreatType(), al.getRiskScore());
                    refresh(service.captureDashboardSnapshot());
                });

                Region sp = new Region();
                HBox.setHgrow(sp, Priority.ALWAYS);
                HBox row = new HBox(12, dot, new VBox(2, threat, ip), sp, riskPill, actBtn);
                row.setAlignment(Pos.CENTER_LEFT);
                row.getStyleClass().add("stat-row-card");
                statRowsBox.getChildren().add(row);
            }
        }

        if (feedBox.getChildren().size() < 4 && !alerts.isEmpty()) {
            int maxFeed = Math.min(5, alerts.size());
            for (int i = 0; i < maxFeed; i++) {
                SecurityAlert al = alerts.get(i);
                Label hdr = new Label(al.getSourceIp() + "  •  " + TimeUtils.formatShort(al.getTimestamp()));
                hdr.setStyle("-fx-font-weight: 600; -fx-font-size: 11.5px;");
                VBox card = new VBox(4, hdr, wrapSecondary(al.getThreatType() + " — " + al.getDescription()));
                card.getStyleClass().add("mini-card");
                feedBox.getChildren().add(card);
            }
        }
    }

    private String formatCompact(long value) {
        if (value >= 1_000_000) return String.format("%.1fM", value / 1_000_000.0);
        if (value >= 1_000) return String.format("%.1fk", value / 1_000.0);
        return String.valueOf(value);
    }
}
