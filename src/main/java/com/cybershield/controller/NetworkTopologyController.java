package com.cybershield.controller;

import com.cybershield.model.DashboardSnapshot;
import com.cybershield.model.TopologyEdge;
import com.cybershield.model.TopologyNode;
import com.cybershield.service.CyberShieldService;
import com.cybershield.util.TimeUtils;
import com.cybershield.view.UiIcons;
import javafx.animation.AnimationTimer;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.canvas.Canvas;
import javafx.scene.canvas.GraphicsContext;
import javafx.scene.control.Button;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.Separator;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.scene.paint.Color;
import javafx.scene.text.Font;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public class NetworkTopologyController implements DashboardPage {

    private final CyberShieldService service;
    private final HBox root;
    private final Canvas canvas = new Canvas(860, 460);
    private final Map<String, double[]> nodePositions = new HashMap<>();
    private List<TopologyNode> currentNodes = List.of();
    private List<TopologyEdge> currentEdges = List.of();
    private String selectedIp = null;
    private String draggingIp = null;
    private boolean manualLayout = false;

    private double zoom = 1.0;
    private double panX = 0.0;
    private double panY = 0.0;
    private double lastMouseX = 0.0;
    private double lastMouseY = 0.0;
    private double animPhase = 0.0;

    private final ComboBox<String> deviceFilter = new ComboBox<>();
    private final VBox inspectorPanel = new VBox(12);
    private final Label inspTitle = new Label("No device selected");
    private final Label inspMeta = new Label();
    private final Label inspStats = new Label();
    private final Button blockToggleBtn = new Button("Block IP");

    public NetworkTopologyController(CyberShieldService service) {
        this.service = service;
        this.root = buildView();
        setupInteractions();
        new AnimationTimer() {
            @Override
            public void handle(long now) {
                animPhase = (animPhase + 0.015) % 1.0;
                drawTopology();
            }
        }.start();
    }

    private HBox buildView() {
        VBox mainCol = new VBox(14);
        mainCol.setFillWidth(true);
        HBox.setHgrow(mainCol, Priority.ALWAYS);

        Label title = new Label("Network");
        title.getStyleClass().add("page-title");
        Label subtitle = new Label("Simulated host topology, active links, and device containment.");
        subtitle.getStyleClass().add("page-subtitle");

        deviceFilter.getItems().addAll("All devices", "Servers", "Workstations", "Threat sources", "Blocked");
        deviceFilter.getSelectionModel().selectFirst();
        deviceFilter.valueProperty().addListener((o, ov, nv) -> drawTopology());

        Button zoomInBtn = new Button("Zoom in");
        zoomInBtn.getStyleClass().add("btn-secondary");
        zoomInBtn.setOnAction(e -> zoom = Math.min(2.2, zoom + 0.15));

        Button zoomOutBtn = new Button("Zoom out");
        zoomOutBtn.getStyleClass().add("btn-secondary");
        zoomOutBtn.setOnAction(e -> zoom = Math.max(0.5, zoom - 0.15));

        Button autoLayoutBtn = new Button("Reset layout");
        autoLayoutBtn.getStyleClass().add("btn-secondary");
        autoLayoutBtn.setOnAction(e -> {
            manualLayout = false;
            zoom = 1.0;
            panX = 0.0;
            panY = 0.0;
            layoutNodes(currentNodes);
        });

        Region sp = new Region();
        HBox.setHgrow(sp, Priority.ALWAYS);
        HBox toolbar = new HBox(8, deviceFilter, sp, zoomInBtn, zoomOutBtn, autoLayoutBtn);
        toolbar.setAlignment(Pos.CENTER_LEFT);

        StackPane canvasWrap = new StackPane(canvas);
        canvasWrap.getStyleClass().add("surface-panel");
        canvasWrap.setMinHeight(460);
        VBox.setVgrow(canvasWrap, Priority.ALWAYS);
        canvas.widthProperty().bind(canvasWrap.widthProperty().subtract(32));
        canvas.heightProperty().bind(canvasWrap.heightProperty().subtract(32));

        mainCol.getChildren().addAll(new VBox(3, title, subtitle), toolbar, canvasWrap);

        Button closeBtn = new Button();
        closeBtn.setGraphic(UiIcons.close());
        closeBtn.getStyleClass().add("icon-btn");
        closeBtn.setOnAction(e -> {
            inspectorPanel.setVisible(false);
            inspectorPanel.setManaged(false);
        });

        Label inspHeader = new Label("Device Inspector");
        inspHeader.getStyleClass().add("section-title");
        Region isp = new Region();
        HBox.setHgrow(isp, Priority.ALWAYS);
        HBox inspTop = new HBox(8, inspHeader, isp, closeBtn);
        inspTop.setAlignment(Pos.CENTER_LEFT);

        inspTitle.getStyleClass().add("inspector-title");
        inspMeta.getStyleClass().add("mono-text");
        inspStats.setWrapText(true);
        inspStats.getStyleClass().add("secondary-label");

        blockToggleBtn.setMaxWidth(Double.MAX_VALUE);
        blockToggleBtn.setOnAction(e -> {
            if (selectedIp != null) {
                if (service.isIpBlocked(selectedIp)) service.unblockIp(selectedIp);
                else service.blockIp(selectedIp, "Manual topology containment", 85);
                refresh(service.captureDashboardSnapshot());
                updateInspector();
            }
        });

        inspectorPanel.getChildren().addAll(inspTop, new Separator(), inspTitle, inspMeta, inspStats, new Separator(), blockToggleBtn);
        inspectorPanel.getStyleClass().add("inspector-panel");
        inspectorPanel.setVisible(false);
        inspectorPanel.setManaged(false);

        HBox layout = new HBox(0, mainCol, inspectorPanel);
        layout.setFillHeight(true);
        return layout;
    }

    private void setupInteractions() {
        canvas.setOnScroll(e -> {
            double factor = e.getDeltaY() > 0 ? 1.1 : 0.9;
            zoom = Math.max(0.5, Math.min(2.4, zoom * factor));
        });

        canvas.setOnMousePressed(e -> {
            lastMouseX = e.getX();
            lastMouseY = e.getY();
            double wx = (e.getX() - panX) / zoom;
            double wy = (e.getY() - panY) / zoom;
            draggingIp = findNodeAt(wx, wy);
            if (draggingIp != null) {
                selectedIp = draggingIp;
                updateInspector();
            }
        });

        canvas.setOnMouseDragged(e -> {
            double dx = e.getX() - lastMouseX;
            double dy = e.getY() - lastMouseY;
            lastMouseX = e.getX();
            lastMouseY = e.getY();

            if (draggingIp != null) {
                manualLayout = true;
                double[] pos = nodePositions.get(draggingIp);
                if (pos != null) {
                    pos[0] += dx / zoom;
                    pos[1] += dy / zoom;
                }
            } else {
                panX += dx;
                panY += dy;
            }
        });

        canvas.setOnMouseReleased(e -> draggingIp = null);
    }

    private String findNodeAt(double wx, double wy) {
        for (TopologyNode node : currentNodes) {
            double[] pos = nodePositions.get(node.ipAddress());
            if (pos != null) {
                double dx = wx - pos[0];
                double dy = wy - pos[1];
                if (dx * dx + dy * dy <= 20 * 20) {
                    return node.ipAddress();
                }
            }
        }
        return null;
    }

    private void updateInspector() {
        if (selectedIp == null) return;
        TopologyNode match = currentNodes.stream()
                .filter(n -> n.ipAddress().equals(selectedIp))
                .findFirst()
                .orElse(null);
        if (match == null) return;

        inspTitle.setText(match.label());
        inspMeta.setText(match.ipAddress() + "  •  " + match.nodeType());
        inspStats.setText(String.format(
                "Status: %s\nEvents: %d\nMax Risk: %d / 100\nLast Seen: %s",
                match.blocked() ? "Blocked" : "Active",
                match.eventCount(),
                match.maxRiskScore(),
                TimeUtils.formatFull(match.lastSeen())
        ));
        blockToggleBtn.setText(match.blocked() ? "Unblock IP" : "Block IP");
        blockToggleBtn.getStyleClass().setAll(match.blocked() ? "btn-secondary" : "btn-danger");

        inspectorPanel.setVisible(true);
        inspectorPanel.setManaged(true);
    }

    private void layoutNodes(List<TopologyNode> nodes) {
        double w = Math.max(600, canvas.getWidth());
        double h = Math.max(360, canvas.getHeight());
        List<TopologyNode> servers = new ArrayList<>();
        List<TopologyNode> hosts = new ArrayList<>();
        List<TopologyNode> threats = new ArrayList<>();
        for (TopologyNode n : nodes) {
            if (!manualLayout || !nodePositions.containsKey(n.ipAddress())) {
                switch (n.nodeType()) {
                    case SERVER -> servers.add(n);
                    case WORKSTATION -> hosts.add(n);
                    case THREAT_SOURCE -> threats.add(n);
                }
            }
        }
        if (!hosts.isEmpty()) placeColumn(hosts, w * 0.18, h);
        if (!servers.isEmpty()) placeColumn(servers, w * 0.50, h);
        if (!threats.isEmpty()) placeColumn(threats, w * 0.82, h);
    }

    private void placeColumn(List<TopologyNode> group, double x, double h) {
        int n = group.size();
        for (int i = 0; i < n; i++) {
            double y = ((i + 1.0) / (n + 1.0)) * h;
            nodePositions.put(group.get(i).ipAddress(), new double[]{x, y});
        }
    }

    private boolean passesFilter(TopologyNode node) {
        String f = deviceFilter.getValue();
        if (f == null || "All devices".equals(f)) return true;
        return switch (f) {
            case "Servers" -> node.nodeType() == TopologyNode.NodeType.SERVER;
            case "Workstations" -> node.nodeType() == TopologyNode.NodeType.WORKSTATION;
            case "Threat sources" -> node.nodeType() == TopologyNode.NodeType.THREAT_SOURCE;
            case "Blocked" -> node.blocked();
            default -> true;
        };
    }

    private void drawTopology() {
        GraphicsContext gc = canvas.getGraphicsContext2D();
        double w = canvas.getWidth();
        double h = canvas.getHeight();
        boolean dark = service.getConfig().isDarkTheme();

        gc.setFill(Color.web(dark ? "#070707" : "#F5F5F5"));
        gc.fillRect(0, 0, w, h);

        gc.save();
        gc.translate(panX, panY);
        gc.scale(zoom, zoom);

        gc.setStroke(Color.web(dark ? "#1F1F1F" : "#E5E5E5"));
        gc.setLineWidth(1);
        for (double gx = -400; gx < w + 400; gx += 48) gc.strokeLine(gx, -400, gx, h + 400);
        for (double gy = -400; gy < h + 400; gy += 48) gc.strokeLine(-400, gy, w + 400, gy);

        for (TopologyEdge edge : currentEdges) {
            double[] src = nodePositions.get(edge.sourceIp());
            double[] dst = nodePositions.get(edge.destinationIp());
            if (src == null || dst == null) continue;

            Color edgeColor = edge.suspicious() ? Color.web("#EF4444", 0.80) : Color.web(dark ? "#38BDF8" : "#0284C7", 0.42);
            gc.setStroke(edgeColor);
            gc.setLineWidth(edge.suspicious() ? 1.5 : 1.0);
            gc.strokeLine(src[0], src[1], dst[0], dst[1]);

            double px = src[0] + (dst[0] - src[0]) * animPhase;
            double py = src[1] + (dst[1] - src[1]) * animPhase;
            gc.setFill(edge.suspicious() ? Color.web("#EF4444") : Color.web(dark ? "#38BDF8" : "#0284C7"));
            gc.fillOval(px - 2.2, py - 2.2, 4.4, 4.4);
        }

        gc.setFont(Font.font("Consolas", 11));
        for (TopologyNode node : currentNodes) {
            if (!passesFilter(node)) continue;
            double[] pos = nodePositions.get(node.ipAddress());
            if (pos == null) continue;
            double x = pos[0];
            double y = pos[1];

            Color stroke = switch (node.nodeType()) {
                case SERVER -> Color.web(dark ? "#38BDF8" : "#0284C7");
                case WORKSTATION -> Color.web("#10B981");
                case THREAT_SOURCE -> Color.web("#F59E0B");
            };
            if (node.blocked()) stroke = Color.web("#EF4444");

            if (node.ipAddress().equals(selectedIp)) {
                gc.setStroke(Color.web("#EF4444"));
                gc.setLineWidth(2);
                gc.strokeRoundRect(x - 16, y - 16, 32, 32, 8, 8);
            }

            gc.setFill(Color.web(dark ? "#141414" : "#FFFFFF"));
            gc.setStroke(stroke);
            gc.setLineWidth(1.8);
            if (node.nodeType() == TopologyNode.NodeType.SERVER) {
                gc.fillRoundRect(x - 12, y - 12, 24, 24, 5, 5);
                gc.strokeRoundRect(x - 12, y - 12, 24, 24, 5, 5);
            } else {
                gc.fillOval(x - 11, y - 11, 22, 22);
                gc.strokeOval(x - 11, y - 11, 22, 22);
            }

            gc.setFill(Color.web(dark ? "#F5F5F5" : "#171717"));
            gc.fillText(node.label(), x - 24, y + 24);
            gc.setFill(Color.web(dark ? "#737373" : "#737373"));
            gc.fillText(node.ipAddress(), x - 34, y + 36);
        }
        gc.restore();
    }

    @Override
    public Node getView() {
        return root;
    }

    @Override
    public void refresh(DashboardSnapshot snapshot) {
        currentNodes = service.getTopologyNodes();
        currentEdges = service.getRecentTopologyEdges(25);
        layoutNodes(currentNodes);
        if (selectedIp != null) {
            updateInspector();
        }
    }
}
