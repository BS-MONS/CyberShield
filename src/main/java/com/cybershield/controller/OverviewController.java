package com.cybershield.controller;

import com.cybershield.model.DashboardSnapshot;
import com.cybershield.model.SecurityAlert;
import com.cybershield.model.SystemMetricsSnapshot;
import com.cybershield.model.TopologyNode;
import com.cybershield.service.CyberShieldService;
import com.cybershield.util.TimeUtils;
import com.cybershield.view.CyberCore3DView;
import com.cybershield.view.UiIcons;
import javafx.animation.AnimationTimer;
import javafx.animation.ScaleTransition;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.canvas.Canvas;
import javafx.scene.canvas.GraphicsContext;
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
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.scene.paint.Color;
import javafx.scene.shape.Circle;
import javafx.scene.shape.Rectangle;
import javafx.scene.text.Font;
import javafx.scene.transform.Rotate;
import javafx.util.Duration;

import java.time.Instant;
import java.util.List;
import java.util.Random;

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
    private CyberCore3DView cyberCore3D;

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

        rateBadgeLbl.getStyleClass().add("metric-highlight");
        Region sp = new Region();
        HBox.setHgrow(sp, Priority.ALWAYS);
        Label liveRateTitle = new Label("Live Rate");
        liveRateTitle.getStyleClass().add("card-title-bold");
        HBox chartTop = new HBox(liveRateTitle, sp, rateBadgeLbl);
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

        simStateLbl.getStyleClass().add("section-title");
        queueLbl.getStyleClass().add("secondary-label");
        HBox simBtns = new HBox(6, startBtn, pauseBtn, stopBtn);
        Label engTitle = new Label("Engine Control");
        engTitle.getStyleClass().add("card-title-bold");
        VBox simCard = new VBox(8, engTitle, simStateLbl, queueLbl, simBtns);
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

        Label heroTitle = new Label("// CYBERSHIELD");
        heroTitle.getStyleClass().add("page-title");
        Label heroSub = new Label("> RED-OPS INTRUSION DEFENSE • drag 3D shield core");
        heroSub.getStyleClass().add("page-subtitle");

        heroEventsLbl.getStyleClass().add("hero-stat-value");
        heroRateLbl.getStyleClass().add("pill-badge-blue");
        Button burstBtn = new Button("INJECT_10K");
        burstBtn.getStyleClass().add("btn-primary");
        burstBtn.setOnAction(e -> service.generateBurstEvents(10_000));

        Label eventsCap = new Label("PACKETS_CAPTURED");
        eventsCap.getStyleClass().add("muted-label");

        HBox heroActions = new HBox(12, new VBox(1, eventsCap, heroEventsLbl), heroRateLbl, burstBtn);
        heroActions.setAlignment(Pos.CENTER_LEFT);

        VBox heroInfo = new VBox(10,
                new HBox(10, UiIcons.brandMark(26), new VBox(2, heroTitle, heroSub)),
                heroActions);
        heroInfo.setAlignment(Pos.CENTER_LEFT);

        cyberCore3D = new CyberCore3DView(178, 138);

        Region sp = new Region();
        HBox.setHgrow(sp, Priority.ALWAYS);
        HBox heroContent = new HBox(16, heroInfo, sp, cyberCore3D);
        heroContent.setAlignment(Pos.CENTER_LEFT);

        Canvas matrixBg = buildMatrixRainCanvas();
        matrixBg.setManaged(false);
        StackPane heroDeck = new StackPane(matrixBg, heroContent);
        heroDeck.getStyleClass().add("hero-deck-card");
        matrixBg.widthProperty().bind(heroDeck.widthProperty());
        matrixBg.heightProperty().bind(heroDeck.heightProperty());
        Rectangle clip = new Rectangle();
        clip.setArcWidth(22);
        clip.setArcHeight(22);
        clip.widthProperty().bind(heroDeck.widthProperty());
        clip.heightProperty().bind(heroDeck.heightProperty());
        heroDeck.setClip(clip);

        VBox blueCard = featureCard("PACKET_STREAM", blueValueLbl, blueSubLbl, "feature-card-blue");
        VBox purpleCard = featureCard("NEURAL_RECON", purpleValueLbl, purpleSubLbl, "feature-card-purple");
        VBox coralCard = featureCard("BREACH_ALERTS", coralValueLbl, coralSubLbl, "feature-card-coral");
        HBox featureRow = new HBox(14, blueCard, purpleCard, coralCard);
        for (Node n : featureRow.getChildren()) {
            HBox.setHgrow(n, Priority.ALWAYS);
        }

        Label statTitle = new Label("> LIVE_THREAT_LOG");
        statTitle.getStyleClass().add("section-title");

        ScrollPane rowsScroll = new ScrollPane(statRowsBox);
        rowsScroll.setFitToWidth(true);
        rowsScroll.setHbarPolicy(ScrollPane.ScrollBarPolicy.NEVER);
        VBox.setVgrow(rowsScroll, Priority.ALWAYS);

        center.getChildren().addAll(heroDeck, featureRow, statTitle, rowsScroll);
        return center;
    }

    private Canvas buildMatrixRainCanvas() {
        Canvas canvas = new Canvas(680, 166);
        canvas.setMouseTransparent(true);
        Random rng = new Random();
        String chars = "01ABCDEF#$*";
        int cols = 42;
        double[] drops = new double[cols];
        for (int i = 0; i < cols; i++) {
            drops[i] = rng.nextDouble() * 14.0;
        }
        GraphicsContext gc = canvas.getGraphicsContext2D();
        Font mono = Font.font("Consolas", 11);

        new AnimationTimer() {
            private long last = 0;

            @Override
            public void handle(long now) {
                if (now - last < 85_000_000L) return;
                last = now;
                double w = canvas.getWidth();
                double h = canvas.getHeight();
                if (w <= 0 || h <= 0) return;

                boolean dark = service.getConfig().isDarkTheme();
                gc.clearRect(0, 0, w, h);
                gc.setFont(mono);
                double step = w / cols;
                for (int i = 0; i < cols; i++) {
                    double x = i * step + 4;
                    double y = drops[i] * 13.0;
                    for (int t = 0; t < 4; t++) {
                        double ty = y - t * 13.0;
                        if (ty < 0 || ty > h + 12) continue;
                        double alpha = dark ? (0.20 - t * 0.045) : (0.14 - t * 0.03);
                        boolean cyanCol = (i % 4 == 0);
                        if (dark) {
                            gc.setFill(cyanCol
                                    ? Color.rgb(56, 189, 248, Math.max(0.02, alpha * 0.85))
                                    : Color.rgb(220, 38, 38, Math.max(0.02, alpha)));
                        } else {
                            gc.setFill(cyanCol
                                    ? Color.rgb(2, 132, 199, Math.max(0.02, alpha * 0.85))
                                    : Color.rgb(185, 28, 28, Math.max(0.02, alpha)));
                        }
                        char ch = chars.charAt(rng.nextInt(chars.length()));
                        gc.fillText(String.valueOf(ch), x, ty);
                    }
                    drops[i] += 0.55 + (i % 3) * 0.12;
                    if (y - 40 > h && rng.nextDouble() > 0.72) {
                        drops[i] = rng.nextDouble() * -4.0;
                    }
                }
            }
        }.start();
        return canvas;
    }

    private VBox featureCard(String title, Label valueLbl, Label subLbl, String styleClass) {
        Label t = new Label(title);
        t.getStyleClass().add("feature-card-title");
        valueLbl.getStyleClass().add("feature-card-value");
        subLbl.getStyleClass().add("feature-card-sub");
        VBox card = new VBox(8, t, valueLbl, subLbl);
        card.getStyleClass().add(styleClass);
        install3DTilt(card);
        return card;
    }

    private void install3DTilt(Node card) {
        Rotate rx = new Rotate(0, Rotate.X_AXIS);
        Rotate ry = new Rotate(0, Rotate.Y_AXIS);
        card.getTransforms().addAll(rx, ry);

        ScaleTransition liftUp = new ScaleTransition(Duration.millis(140), card);
        liftUp.setToX(1.028);
        liftUp.setToY(1.028);
        ScaleTransition liftDown = new ScaleTransition(Duration.millis(160), card);
        liftDown.setToX(1.0);
        liftDown.setToY(1.0);

        card.setOnMouseEntered(e -> {
            liftDown.stop();
            liftUp.playFromStart();
        });
        card.setOnMouseMoved(e -> {
            double w = Math.max(1, card.getBoundsInLocal().getWidth());
            double h = Math.max(1, card.getBoundsInLocal().getHeight());
            rx.setPivotX(w / 2.0);
            rx.setPivotY(h / 2.0);
            ry.setPivotX(w / 2.0);
            ry.setPivotY(h / 2.0);
            double nx = (e.getX() / w) - 0.5;
            double ny = (e.getY() / h) - 0.5;
            ry.setAngle(nx * 14.0);
            rx.setAngle(-ny * 10.0);
        });
        card.setOnMouseExited(e -> {
            rx.setAngle(0);
            ry.setAngle(0);
            liftUp.stop();
            liftDown.playFromStart();
        });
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
        if (cyberCore3D != null) {
            cyberCore3D.updateState(
                    snapshot.simulationState(),
                    snapshot.eventsPerSecond(),
                    snapshot.detectedThreats(),
                    service.getConfig().isDarkTheme()
            );
        }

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
            Circle dot = new Circle(4, Color.web(n.blocked() ? "#EF4444" : "#38BDF8"));
            Label name = new Label(n.label());
            name.getStyleClass().add("host-name");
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
                Circle dot = new Circle(5, Color.web(al.getRiskScore() >= 80 ? "#EF4444" : "#F59E0B"));
                Label threat = new Label(al.getThreatType());
                threat.getStyleClass().add("row-title");
                Label ip = new Label(al.getSourceIp());
                ip.getStyleClass().add("mono-text");
                Label riskPill = new Label("Risk " + al.getRiskScore());
                riskPill.getStyleClass().add(al.getRiskScore() >= 80 ? "pill-badge-red" : "pill-badge-orange");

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
                hdr.getStyleClass().add("feed-header");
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
