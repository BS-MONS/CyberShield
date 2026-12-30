package com.cybershield.controller;

import com.cybershield.model.DashboardSnapshot;
import com.cybershield.model.NotificationItem;
import com.cybershield.model.ThreatSeverity;
import com.cybershield.service.CyberShieldService;
import com.cybershield.service.NotificationService;
import com.cybershield.util.TimeUtils;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;

public class NotificationCenterController implements DashboardPage {

    private final CyberShieldService service;
    private final VBox root;
    private final ObservableList<NotificationItem> data = FXCollections.observableArrayList();
    private final Label unreadLabel = new Label("Unread: 0");

    public NotificationCenterController(CyberShieldService service) {
        this.service = service;
        this.root = buildView();
    }

    @SuppressWarnings("unchecked")
    private VBox buildView() {
        NotificationService ns = service.getNotificationService();
        VBox container = new VBox(14);
        container.setFillWidth(true);

        Label title = new Label("Notification Center");
        title.getStyleClass().add("page-title");
        Label subtitle = new Label("Deduplicated real-time security alerts, severity sound preferences, and read/unread history");
        subtitle.getStyleClass().add("page-subtitle");

        Button markReadBtn = new Button("Mark All Read");
        markReadBtn.getStyleClass().add("btn-primary");
        markReadBtn.setOnAction(e -> {
            ns.markAllRead();
            refresh(service.captureDashboardSnapshot());
        });

        Button clearBtn = new Button("Clear History");
        clearBtn.getStyleClass().add("btn-danger");
        clearBtn.setOnAction(e -> {
            ns.clear();
            refresh(service.captureDashboardSnapshot());
        });

        CheckBox soundCheck = new CheckBox("Severity Sound Alerts");
        soundCheck.setSelected(ns.isSoundEnabled());
        soundCheck.setOnAction(e -> ns.setSoundEnabled(soundCheck.isSelected()));

        ComboBox<ThreatSeverity> minSev = new ComboBox<>();
        minSev.getItems().addAll(ThreatSeverity.values());
        minSev.setValue(ns.getMinimumSeverity());
        minSev.setOnAction(e -> ns.setMinimumSeverity(minSev.getValue()));

        HBox bar = new HBox(12, unreadLabel, markReadBtn, clearBtn, soundCheck, new Label("Min Severity:"), minSev);
        bar.setAlignment(Pos.CENTER_LEFT);
        bar.getStyleClass().add("card");

        TableView<NotificationItem> table = new TableView<>(data);
        VBox.setVgrow(table, Priority.ALWAYS);

        TableColumn<NotificationItem, String> stateCol = new TableColumn<>("State");
        stateCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().isRead() ? "READ" : "UNREAD"));
        stateCol.setPrefWidth(80);

        TableColumn<NotificationItem, String> timeCol = new TableColumn<>("Time");
        timeCol.setCellValueFactory(c -> new SimpleStringProperty(TimeUtils.formatFull(c.getValue().getTimestamp())));
        timeCol.setPrefWidth(145);

        TableColumn<NotificationItem, String> sevCol = new TableColumn<>("Severity");
        sevCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getSeverity().name()));
        sevCol.setPrefWidth(95);

        TableColumn<NotificationItem, String> titleCol = new TableColumn<>("Notification");
        titleCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getTitle()));
        titleCol.setPrefWidth(240);

        TableColumn<NotificationItem, String> msgCol = new TableColumn<>("Details");
        msgCol.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getMessage()));
        msgCol.setPrefWidth(300);

        table.getColumns().addAll(stateCol, timeCol, sevCol, titleCol, msgCol);
        container.getChildren().addAll(new VBox(3, title, subtitle), bar, table);
        return container;
    }

    @Override
    public Node getView() {
        return root;
    }

    @Override
    public void refresh(DashboardSnapshot snapshot) {
        NotificationService ns = service.getNotificationService();
        data.setAll(ns.getHistorySnapshot());
        unreadLabel.setText("Unread: " + ns.getUnreadCount());
    }
}
