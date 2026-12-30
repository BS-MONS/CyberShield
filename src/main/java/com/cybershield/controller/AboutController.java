package com.cybershield.controller;

import com.cybershield.config.VersionInfo;
import com.cybershield.model.DashboardSnapshot;
import com.cybershield.service.CyberShieldService;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ListView;
import javafx.scene.image.Image;
import javafx.scene.image.ImageView;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;

public class AboutController implements DashboardPage {

    private final CyberShieldService service;
    private final VBox root;

    public AboutController(CyberShieldService service) {
        this.service = service;
        this.root = buildView();
    }

    private VBox buildView() {
        VBox container = new VBox(16);
        container.setFillWidth(true);

        ImageView logoView = new ImageView();
        var iconUrl = getClass().getResource("/icons/cybershield.png");
        if (iconUrl != null) {
            logoView.setImage(new Image(iconUrl.toExternalForm()));
            logoView.setFitWidth(72);
            logoView.setFitHeight(72);
        }

        Label nameLbl = new Label(VersionInfo.APP_NAME + " — v" + VersionInfo.VERSION);
        nameLbl.getStyleClass().add("page-title");
        Label copyLbl = new Label(VersionInfo.COPYRIGHT + " | Release Date: " + VersionInfo.RELEASE_DATE);
        copyLbl.getStyleClass().add("page-subtitle");
        Label creditsLbl = new Label("Architecture: Java 21, JavaFX 21, SQLite WAL, Apache PDFBox 3.0.3, JUnit 5, JaCoCo 0.8.12");
        Label dataDirLbl = new Label("User Data Directory: " + service.getAppDataManager().getDataDir());

        Button updateBtn = new Button("Check for Updates (Offline)");
        updateBtn.getStyleClass().add("btn-primary");
        updateBtn.setOnAction(e -> {
            Alert info = new Alert(Alert.AlertType.INFORMATION, VersionInfo.checkUpdatesOffline());
            info.setHeaderText("CyberShield Update Status");
            info.showAndWait();
        });

        HBox headerCard = new HBox(18, logoView, new VBox(6, nameLbl, copyLbl, creditsLbl, dataDirLbl, updateBtn));
        headerCard.setAlignment(Pos.CENTER_LEFT);
        headerCard.getStyleClass().add("card");

        ListView<String> historyList = new ListView<>();
        historyList.getItems().addAll(VersionInfo.getReleaseHistory());
        VBox.setVgrow(historyList, Priority.ALWAYS);
        VBox historyCard = new VBox(8, new Label("Release History & Changelog"), historyList);
        historyCard.getStyleClass().add("card");

        container.getChildren().addAll(headerCard, historyCard);
        return container;
    }

    @Override
    public Node getView() {
        return root;
    }

    @Override
    public void refresh(DashboardSnapshot snapshot) {
        
    }
}
