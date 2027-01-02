package com.cybershield.view;

import atlantafx.base.theme.CupertinoLight;
import atlantafx.base.theme.PrimerDark;
import com.cybershield.controller.AboutController;
import com.cybershield.controller.AiIntelligenceController;
import com.cybershield.controller.AnalyticsController;
import com.cybershield.controller.DashboardPage;
import com.cybershield.controller.EventExplorerController;
import com.cybershield.controller.GlobalThreatMapController;
import com.cybershield.controller.IncidentWorkspaceController;
import com.cybershield.controller.LiveMonitorController;
import com.cybershield.controller.MlLabController;
import com.cybershield.controller.NetworkTopologyController;
import com.cybershield.controller.NotificationCenterController;
import com.cybershield.controller.OverviewController;
import com.cybershield.controller.PerformanceLabController;
import com.cybershield.controller.PresentationModeController;
import com.cybershield.controller.ReportingCenterController;
import com.cybershield.controller.SettingsController;
import com.cybershield.controller.StressLabController;
import com.cybershield.controller.SystemHealthController;
import com.cybershield.controller.ThreadMonitorController;
import com.cybershield.controller.ThreatManagementController;
import com.cybershield.model.DashboardSnapshot;
import com.cybershield.model.SecurityAlert;
import com.cybershield.model.SimulationState;
import com.cybershield.model.ThreatSeverity;
import com.cybershield.service.CyberShieldService;
import javafx.animation.Animation;
import javafx.animation.FadeTransition;
import javafx.animation.PauseTransition;
import javafx.application.Application;
import javafx.application.Platform;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.MenuButton;
import javafx.scene.control.MenuItem;
import javafx.scene.control.ProgressBar;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.SeparatorMenuItem;
import javafx.scene.control.Tab;
import javafx.scene.control.TabPane;
import javafx.scene.image.Image;
import javafx.scene.input.KeyCode;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.scene.paint.Color;
import javafx.scene.shape.Circle;
import javafx.stage.Stage;
import javafx.stage.StageStyle;
import javafx.util.Duration;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

public class MainApp extends Application {

    private CyberShieldService service;
    private ScheduledExecutorService uiRefresher;

    private final Map<String, DashboardPage> pages = new LinkedHashMap<>();
    private final Map<String, Button> navButtons = new LinkedHashMap<>();
    private String activePageKey = "Overview";

    private Stage stage;
    private Scene scene;
    private StackPane contentContainer;
    private Label headerStatusLabel;
    private Circle headerStatusDot;
    private FadeTransition pulseTransition;
    private Button notifBtn;
    private Button themeBtn;
    private Label toastLabel;
    private String lastNotifiedAlertId = null;

    @Override
    public void start(Stage primaryStage) {
        this.stage = primaryStage;
        Stage splash = showSplashScreen();
        this.service = new CyberShieldService();

        var iconUrl = getClass().getResource("/icons/cybershield.png");
        if (iconUrl != null) {
            primaryStage.getIcons().add(new Image(iconUrl.toExternalForm()));
        }

        registerPages();

        BorderPane rootLayout = new BorderPane();
        rootLayout.setTop(buildTopBar());

        contentContainer = new StackPane();
        contentContainer.getStyleClass().add("content-area");
        ScrollPane scrollPane = new ScrollPane(contentContainer);
        scrollPane.setFitToWidth(true);
        scrollPane.setFitToHeight(true);

        toastLabel = new Label();
        toastLabel.getStyleClass().add("toast-banner");
        toastLabel.setVisible(false);
        StackPane.setAlignment(toastLabel, Pos.BOTTOM_RIGHT);
        StackPane.setMargin(toastLabel, new Insets(18));

        rootLayout.setCenter(new StackPane(scrollPane, toastLabel));
        switchPage("Overview");

        scene = new Scene(rootLayout, 1380, 840);
        scene.setOnKeyPressed(e -> {
            if (e.getCode() == KeyCode.F11) {
                stage.setFullScreen(!stage.isFullScreen());
            }
        });
        applyTheme();

        primaryStage.setTitle("CyberShield");
        primaryStage.setScene(scene);
        primaryStage.setMinWidth(1160);
        primaryStage.setMinHeight(720);
        splash.close();
        primaryStage.show();

        startUiRefresher();

        if (service.getAppDataManager().isFirstLaunch()) {
            Platform.runLater(() -> {
                boolean runDemo = OnboardingWizard.showAndWait(primaryStage, service, this::applyTheme);
                if (runDemo) {
                    switchPage("Reports");
                }
            });
        }
    }

    private void registerPages() {
        pages.put("Overview", new OverviewController(service));
        pages.put("Live Events", tabbedPage(
                new TabSpec("Live Stream", new LiveMonitorController(service)),
                new TabSpec("Event Explorer", new EventExplorerController(service))
        ));
        pages.put("Network", tabbedPage(
                new TabSpec("Topology", new NetworkTopologyController(service)),
                new TabSpec("Threat Map", new GlobalThreatMapController(service))
        ));
        pages.put("Threats", tabbedPage(
                new TabSpec("Threats", new ThreatManagementController(service)),
                new TabSpec("Incidents", new IncidentWorkspaceController(service)),
                new TabSpec("Intelligence", new AiIntelligenceController(service))
        ));
        pages.put("Threads", tabbedPage(
                new TabSpec("Thread Monitor", new ThreadMonitorController(service)),
                new TabSpec("Performance Lab", new PerformanceLabController(service)),
                new TabSpec("Stress Lab", new StressLabController(service)),
                new TabSpec("ML Lab", new MlLabController(service)),
                new TabSpec("Diagnostics", new SystemHealthController(service))
        ));
        pages.put("Reports", tabbedPage(
                new TabSpec("Analytics", new AnalyticsController(service)),
                new TabSpec("Reports", new ReportingCenterController(service)),
                new TabSpec("Alerts", new NotificationCenterController(service)),
                new TabSpec("Demo Mode", new PresentationModeController(service))
        ));
        pages.put("Settings", tabbedPage(
                new TabSpec("Preferences", new SettingsController(service, this::toggleTheme)),
                new TabSpec("About", new AboutController(service))
        ));
    }

    private void startUiRefresher() {
        uiRefresher = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "CyberShield-UI-Refresher");
            t.setDaemon(true);
            return t;
        });
        uiRefresher.scheduleAtFixedRate(() -> {
            DashboardSnapshot snapshot = service.captureDashboardSnapshot();
            List<SecurityAlert> alerts = service.getAlerts();
            long unread = service.getNotificationService().getUnreadCount();
            Platform.runLater(() -> {
                updateStatusIndicators(snapshot.simulationState(), unread);
                DashboardPage current = pages.get(activePageKey);
                if (current != null) {
                    current.refresh(snapshot);
                }
                checkToastNotification(alerts);
            });
        }, 300, 650, TimeUnit.MILLISECONDS);
    }

    private HBox buildTopBar() {
        Label brand = new Label("CyberShield");
        brand.getStyleClass().add("brand-wordmark");
        HBox brandBox = new HBox(8, UiIcons.brandMark(21), brand);
        brandBox.setAlignment(Pos.CENTER_LEFT);

        HBox navStrip = new HBox(6);
        navStrip.setAlignment(Pos.CENTER_LEFT);
        for (String key : pages.keySet()) {
            Button btn = new Button(key);
            btn.setGraphic(iconForPage(key));
            btn.getStyleClass().add("top-nav-btn");
            btn.setOnAction(e -> switchPage(key));
            navButtons.put(key, btn);
            navStrip.getChildren().add(btn);
        }

        headerStatusDot = new Circle(4, Color.web("#64748B"));
        pulseTransition = new FadeTransition(Duration.millis(900), headerStatusDot);
        pulseTransition.setFromValue(1.0);
        pulseTransition.setToValue(0.35);
        pulseTransition.setCycleCount(Animation.INDEFINITE);
        pulseTransition.setAutoReverse(true);

        headerStatusLabel = new Label("Stopped");
        headerStatusLabel.getStyleClass().addAll("status-label", "status-stopped");

        notifBtn = new Button("0");
        notifBtn.setGraphic(UiIcons.bell());
        notifBtn.getStyleClass().add("icon-btn");
        notifBtn.setOnAction(e -> switchPage("Reports"));

        themeBtn = new Button();
        themeBtn.getStyleClass().add("btn-secondary");
        themeBtn.setOnAction(e -> toggleTheme());

        MenuButton moreMenu = new MenuButton();
        moreMenu.setGraphic(UiIcons.settings());
        moreMenu.getStyleClass().add("icon-btn");
        MenuItem themeItem = new MenuItem("Toggle Dark / Light Theme");
        themeItem.setOnAction(e -> toggleTheme());
        MenuItem fullItem = new MenuItem("Fullscreen (F11)");
        fullItem.setOnAction(e -> stage.setFullScreen(!stage.isFullScreen()));
        MenuItem settingsItem = new MenuItem("Settings");
        settingsItem.setOnAction(e -> switchPage("Settings"));
        moreMenu.getItems().addAll(themeItem, fullItem, new SeparatorMenuItem(), settingsItem);

        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);

        HBox header = new HBox(14, brandBox, navStrip, spacer, headerStatusDot, headerStatusLabel, themeBtn, notifBtn, moreMenu);
        header.setAlignment(Pos.CENTER_LEFT);
        header.getStyleClass().add("global-header");
        return header;
    }

    private Node iconForPage(String key) {
        return switch (key) {
            case "Overview" -> UiIcons.overview();
            case "Live Events" -> UiIcons.liveEvents();
            case "Network" -> UiIcons.network();
            case "Threats" -> UiIcons.threats();
            case "Threads" -> UiIcons.threads();
            case "Reports" -> UiIcons.reports();
            default -> UiIcons.settings();
        };
    }

    private void switchPage(String key) {
        activePageKey = key;
        boolean isOverview = "Overview".equals(key);
        contentContainer.setPadding(isOverview ? Insets.EMPTY : new Insets(20, 24, 24, 24));

        DashboardPage page = pages.get(key);
        if (page != null) {
            Node view = page.getView();
            view.setOpacity(0.0);
            contentContainer.getChildren().setAll(view);
            FadeTransition ft = new FadeTransition(Duration.millis(140), view);
            ft.setFromValue(0.0);
            ft.setToValue(1.0);
            ft.play();
            page.refresh(service.captureDashboardSnapshot());
        }
        navButtons.forEach((k, btn) -> {
            btn.getStyleClass().remove("top-nav-btn-active");
            if (k.equals(key)) btn.getStyleClass().add("top-nav-btn-active");
        });
    }

    private void toggleTheme() {
        service.getConfig().setDarkTheme(!service.getConfig().isDarkTheme());
        applyTheme();
    }

    private void applyTheme() {
        boolean dark = service.getConfig().isDarkTheme();
        Application.setUserAgentStylesheet(dark
                ? new PrimerDark().getUserAgentStylesheet()
                : new CupertinoLight().getUserAgentStylesheet());
        String cssPath = dark
                ? "/styles/cybershield-dark.css"
                : "/styles/cybershield-light.css";
        var url = getClass().getResource(cssPath);
        if (url != null) {
            scene.getStylesheets().setAll(url.toExternalForm());
        }
        if (themeBtn != null) {
            themeBtn.setText(dark ? "Light" : "Dark");
        }
    }

    private void updateStatusIndicators(SimulationState state, long unreadNotifications) {
        notifBtn.setText(String.valueOf(unreadNotifications));
        headerStatusLabel.getStyleClass().removeAll("status-running", "status-paused", "status-stopped");
        switch (state) {
            case RUNNING -> {
                headerStatusLabel.setText("SHIELD ON");
                headerStatusLabel.getStyleClass().add("status-running");
                headerStatusDot.setFill(Color.web("#38BDF8"));
                if (pulseTransition.getStatus() != Animation.Status.RUNNING) pulseTransition.play();
            }
            case PAUSED -> {
                headerStatusLabel.setText("PAUSED");
                headerStatusLabel.getStyleClass().add("status-paused");
                headerStatusDot.setFill(Color.web("#F59E0B"));
                pulseTransition.stop();
                headerStatusDot.setOpacity(1.0);
            }
            case STOPPED -> {
                headerStatusLabel.setText("IDLE");
                headerStatusLabel.getStyleClass().add("status-stopped");
                headerStatusDot.setFill(Color.web("#737373"));
                pulseTransition.stop();
                headerStatusDot.setOpacity(1.0);
            }
        }
    }

    private void checkToastNotification(List<SecurityAlert> alerts) {
        if (!service.getConfig().isNotificationsEnabled() || alerts.isEmpty()) return;
        SecurityAlert latest = alerts.get(0);
        if ((latest.getSeverity() == ThreatSeverity.HIGH || latest.getSeverity() == ThreatSeverity.CRITICAL)
                && !latest.getId().equals(lastNotifiedAlertId)) {
            lastNotifiedAlertId = latest.getId();
            toastLabel.setText(String.format("%s: %s from %s (Risk %d)",
                    latest.getSeverity(), latest.getThreatType(), latest.getSourceIp(), latest.getRiskScore()));
            toastLabel.setVisible(true);
            PauseTransition hide = new PauseTransition(Duration.seconds(4));
            hide.setOnFinished(e -> toastLabel.setVisible(false));
            hide.playFromStart();
        }
    }

    private Stage showSplashScreen() {
        Stage splash = new Stage(StageStyle.UNDECORATED);
        Label title = new Label("CyberShield");
        title.getStyleClass().add("splash-title");
        Label sub = new Label("Starting engine and loading workspace...");
        sub.getStyleClass().add("splash-subtitle");
        ProgressBar bar = new ProgressBar();
        bar.setPrefWidth(260);

        VBox box = new VBox(12, UiIcons.brandMark(34), title, sub, bar);
        box.setAlignment(Pos.CENTER);
        box.getStyleClass().add("splash-box");
        Scene splashScene = new Scene(box, 420, 240);
        var darkCss = getClass().getResource("/styles/cybershield-dark.css");
        if (darkCss != null) splashScene.getStylesheets().add(darkCss.toExternalForm());
        splash.setScene(splashScene);
        splash.show();
        return splash;
    }

    private record TabSpec(String title, DashboardPage page) {
    }

    private DashboardPage tabbedPage(TabSpec... specs) {
        TabPane tabPane = new TabPane();
        tabPane.setTabClosingPolicy(TabPane.TabClosingPolicy.UNAVAILABLE);
        for (TabSpec spec : specs) {
            Tab tab = new Tab(spec.title(), spec.page().getView());
            tab.setUserData(spec.page());
            tabPane.getTabs().add(tab);
        }
        return new DashboardPage() {
            @Override
            public Node getView() {
                return tabPane;
            }

            @Override
            public void refresh(DashboardSnapshot snapshot) {
                Tab selected = tabPane.getSelectionModel().getSelectedItem();
                if (selected != null && selected.getUserData() instanceof DashboardPage dp) {
                    dp.refresh(snapshot);
                }
            }
        };
    }

    @Override
    public void stop() {
        if (uiRefresher != null) uiRefresher.shutdownNow();
        if (service != null) service.shutdown();
    }

    public static void main(String[] args) {
        launch(args);
    }
}
