package com.cybershield.controller;

import com.cybershield.model.DashboardSnapshot;
import com.cybershield.model.NetworkEvent;
import com.cybershield.service.CyberShieldService;
import com.cybershield.util.GeoLocationUtil;
import com.cybershield.util.GeoLocationUtil.GeoPoint;
import javafx.animation.AnimationTimer;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.canvas.Canvas;
import javafx.scene.canvas.GraphicsContext;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.Slider;
import javafx.scene.layout.HBox;
import javafx.scene.layout.VBox;
import javafx.scene.paint.Color;
import javafx.scene.text.Font;

import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

public class GlobalThreatMapController implements DashboardPage {

    private final CyberShieldService service;
    private final VBox root;
    private final Canvas mapCanvas = new Canvas(900, 420);
    private final ComboBox<String> countryFilter = new ComboBox<>();
    private final Slider playbackSlider = new Slider(10, 100, 100);
    private final Label regionalStatsLabel = new Label("SIMULATED GEOGRAPHIC DATA | Regional stats loading...");

    private List<NetworkEvent> cachedEvents = List.of();
    private double pulse = 0.0;

    public GlobalThreatMapController(CyberShieldService service) {
        this.service = service;
        this.root = buildView();
        new AnimationTimer() {
            @Override
            public void handle(long now) {
                pulse = (pulse + 0.02) % 1.0;
                drawMap();
            }
        }.start();
    }

    private VBox buildView() {
        VBox container = new VBox(14);
        container.setFillWidth(true);

        Label title = new Label("Global Threat Map [SIMULATED GEOGRAPHY]");
        title.getStyleClass().add("page-title");
        Label subtitle = new Label("Animated synthetic threat origins, regional statistics, country filtering, and historical playback");
        subtitle.getStyleClass().add("page-subtitle");

        countryFilter.getItems().add("ALL REGIONS");
        for (GeoPoint gp : GeoLocationUtil.getAllSimulatedRegions()) {
            countryFilter.getItems().add(gp.countryCode() + " - " + gp.countryName());
        }
        countryFilter.getSelectionModel().selectFirst();

        playbackSlider.setPrefWidth(200);
        playbackSlider.setShowTickLabels(true);

        HBox controls = new HBox(14,
                new Label("Filter Region:"), countryFilter,
                new Label("History Playback (%):"), playbackSlider);
        controls.setAlignment(Pos.CENTER_LEFT);
        controls.getStyleClass().add("card");

        VBox mapCard = new VBox(mapCanvas);
        mapCard.getStyleClass().add("card");

        VBox statsCard = new VBox(6, regionalStatsLabel);
        statsCard.getStyleClass().add("card");

        container.getChildren().addAll(new VBox(3, title, subtitle), controls, mapCard, statsCard);
        return container;
    }

    private void drawMap() {
        GraphicsContext gc = mapCanvas.getGraphicsContext2D();
        double w = mapCanvas.getWidth();
        double h = mapCanvas.getHeight();

        boolean dark = service.getConfig().isDarkTheme();
        gc.setFill(Color.web(dark ? "#070707" : "#F5F5F5"));
        gc.fillRect(0, 0, w, h);

        gc.setStroke(Color.web(dark ? "#1F1F1F" : "#E5E5E5"));
        gc.setLineWidth(1);
        for (double x = 0; x < w; x += 60) gc.strokeLine(x, 0, x, h);
        for (double y = 0; y < h; y += 60) gc.strokeLine(0, y, w, y);

        gc.setFill(Color.web(dark ? "#1F1414" : "#D4D4D4"));
        gc.fillRoundRect(w * 0.12, h * 0.16, w * 0.18, h * 0.25, 20, 20); 
        gc.fillRoundRect(w * 0.26, h * 0.48, w * 0.12, h * 0.30, 18, 18); 
        gc.fillRoundRect(w * 0.44, h * 0.14, w * 0.14, h * 0.18, 16, 16); 
        gc.fillRoundRect(w * 0.44, h * 0.34, w * 0.14, h * 0.34, 18, 18); 
        gc.fillRoundRect(w * 0.60, h * 0.14, w * 0.28, h * 0.35, 22, 22); 
        gc.fillRoundRect(w * 0.78, h * 0.58, w * 0.12, h * 0.18, 16, 16); 

        GeoPoint hq = GeoLocationUtil.getDatacenterLocation();
        double hqX = hq.normX() * w;
        double hqY = hq.normY() * h;

        String selectedRegion = countryFilter.getValue();
        int maxCount = Math.max(1, (int) (cachedEvents.size() * (playbackSlider.getValue() / 100.0)));
        int limit = Math.min(cachedEvents.size(), Math.min(40, maxCount));
        List<NetworkEvent> slice = cachedEvents.subList(0, limit);

        for (NetworkEvent ev : slice) {
            GeoPoint src = GeoLocationUtil.resolveIp(ev.getSourceIp());
            if (selectedRegion != null && !"ALL REGIONS".equals(selectedRegion)
                    && !selectedRegion.startsWith(src.countryCode())) {
                continue;
            }
            double sx = src.normX() * w;
            double sy = src.normY() * h;
            if (Math.abs(sx - hqX) < 5 && Math.abs(sy - hqY) < 5) {
                continue;
            }

            Color arcColor = ev.isSuspicious() ? Color.web("#EF4444", 0.85) : Color.web("#38BDF8", 0.44);
            gc.setStroke(arcColor);
            gc.setLineWidth(ev.isSuspicious() ? 2.0 : 1.1);
            gc.strokeLine(sx, sy, hqX, hqY);

            double px = sx + (hqX - sx) * pulse;
            double py = sy + (hqY - sy) * pulse;
            gc.setFill(ev.isSuspicious() ? Color.web("#FF2A2A") : Color.web("#7DD3FC"));
            gc.fillOval(px - 3, py - 3, 6, 6);
        }

        gc.setFont(Font.font("Consolas", 10));
        for (GeoPoint gp : GeoLocationUtil.getAllSimulatedRegions()) {
            double gx = gp.normX() * w;
            double gy = gp.normY() * h;
            gc.setFill(Color.web("#F59E0B"));
            gc.fillOval(gx - 5, gy - 5, 10, 10);
            gc.setFill(Color.web(dark ? "#D4D4D4" : "#262626"));
            gc.fillText(gp.countryCode(), gx + 7, gy + 4);
        }

        gc.setFill(Color.web(dark ? "#38BDF8" : "#0284C7"));
        gc.fillOval(hqX - 8, hqY - 8, 16, 16);
        gc.setFill(Color.web(dark ? "#FFFFFF" : "#171717"));
        gc.fillText("HQ-DC", hqX + 10, hqY + 4);
    }

    @Override
    public Node getView() {
        return root;
    }

    @Override
    public void refresh(DashboardSnapshot snapshot) {
        cachedEvents = service.getRecentEvents(150);
        Map<String, Long> byCountry = cachedEvents.stream()
                .filter(NetworkEvent::isSuspicious)
                .collect(Collectors.groupingBy(e -> GeoLocationUtil.resolveIp(e.getSourceIp()).countryCode(), Collectors.counting()));
        StringBuilder sb = new StringBuilder("SIMULATED GEOGRAPHIC DATA | Suspicious Threats by Origin: ");
        if (byCountry.isEmpty()) {
            sb.append("None yet");
        } else {
            byCountry.forEach((k, v) -> sb.append(k).append("=").append(v).append("  "));
        }
        regionalStatsLabel.setText(sb.toString());
    }
}
