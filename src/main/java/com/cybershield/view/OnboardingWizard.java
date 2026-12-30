package com.cybershield.view;

import com.cybershield.config.SecurityConfig;
import com.cybershield.service.CyberShieldService;
import atlantafx.base.theme.CupertinoLight;
import atlantafx.base.theme.PrimerDark;
import javafx.application.Application;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.ComboBox;
import javafx.scene.control.Label;
import javafx.scene.control.Spinner;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.VBox;
import javafx.stage.Modality;
import javafx.stage.Stage;

import java.util.Locale;
import java.util.ResourceBundle;
import java.util.concurrent.atomic.AtomicBoolean;

public final class OnboardingWizard {

    private OnboardingWizard() {
    }

    public static boolean showAndWait(Stage owner, CyberShieldService service, Runnable onThemeApply) {
        AtomicBoolean startDemo = new AtomicBoolean(false);
        Stage dialog = new Stage();
        dialog.initOwner(owner);
        dialog.initModality(Modality.APPLICATION_MODAL);
        dialog.setTitle("CyberShield v1.0.0 — Setup Wizard");

        SecurityConfig cfg = service.getConfig();
        ComboBox<String> langBox = new ComboBox<>();
        langBox.getItems().addAll("English (en)", "Français (fr)");
        langBox.getSelectionModel().selectFirst();

        ComboBox<String> themeBox = new ComboBox<>();
        themeBox.getItems().addAll("Light Enterprise", "Dark Console");
        themeBox.getSelectionModel().select(cfg.isDarkTheme() ? 1 : 0);

        Spinner<Integer> hostsSpinner = new Spinner<>(1, 32, cfg.getVirtualHostCount());
        Spinner<Integer> poolSpinner = new Spinner<>(1, 32, cfg.getWorkerPoolSize());
        CheckBox autoResponseCheck = new CheckBox("Automatic Threat Containment");
        autoResponseCheck.setSelected(true);
        CheckBox demoCheck = new CheckBox("Start Guided University Demo");
        demoCheck.setSelected(false);

        Label titleLbl = new Label();
        titleLbl.getStyleClass().add("page-title");
        Label subLbl = new Label();
        subLbl.getStyleClass().add("page-subtitle");
        Label lLang = new Label();
        Label lTheme = new Label();
        Label lHosts = new Label();
        Label lPool = new Label();
        Button finishBtn = new Button();
        finishBtn.getStyleClass().add("btn-success");

        Runnable updateLocale = () -> {
            Locale loc = langBox.getValue().contains("(fr)") ? Locale.FRENCH : Locale.ENGLISH;
            ResourceBundle rb = ResourceBundle.getBundle("i18n.messages", loc);
            titleLbl.setText(rb.getString("onboarding.title"));
            subLbl.setText(rb.getString("onboarding.subtitle"));
            lLang.setText(rb.getString("onboarding.language") + ":");
            lTheme.setText(rb.getString("onboarding.theme") + ":");
            lHosts.setText(rb.getString("onboarding.hosts") + ":");
            lPool.setText(rb.getString("onboarding.pool") + ":");
            autoResponseCheck.setText(rb.getString("onboarding.response"));
            demoCheck.setText(rb.getString("onboarding.start_demo"));
            finishBtn.setText(rb.getString("onboarding.finish"));
        };
        updateLocale.run();
        langBox.setOnAction(e -> updateLocale.run());

        GridPane grid = new GridPane();
        grid.setHgap(16);
        grid.setVgap(12);
        grid.addRow(0, lLang, langBox);
        grid.addRow(1, lTheme, themeBox);
        grid.addRow(2, lHosts, hostsSpinner);
        grid.addRow(3, lPool, poolSpinner);
        grid.add(autoResponseCheck, 0, 4, 2, 1);
        grid.add(demoCheck, 0, 5, 2, 1);

        finishBtn.setOnAction(e -> {
            String langCode = langBox.getValue().contains("(fr)") ? "fr" : "en";
            cfg.setDarkTheme(themeBox.getSelectionModel().getSelectedIndex() == 1);
            cfg.setAutoBlockRiskThreshold(autoResponseCheck.isSelected() ? 80 : 100);
            service.applySimulationConfig(hostsSpinner.getValue(), cfg.getSimulationSpeedMs(), cfg.getSuspiciousTrafficRatio());
            service.applyWorkerPoolSize(poolSpinner.getValue());
            service.getAppDataManager().saveConfig(cfg, langCode);
            if (onThemeApply != null) onThemeApply.run();
            startDemo.set(demoCheck.isSelected());
            dialog.close();
        });

        HBox btnBar = new HBox(finishBtn);
        btnBar.setAlignment(Pos.CENTER_RIGHT);

        VBox formCard = new VBox(14, grid);
        formCard.getStyleClass().add("card");

        VBox headerBox = new VBox(4, titleLbl, subLbl);
        VBox root = new VBox(16, headerBox, formCard, btnBar);
        root.setPadding(new Insets(24));
        root.getStyleClass().add("content-area");

        Scene sc = new Scene(root, 520, 400);
        Application.setUserAgentStylesheet(cfg.isDarkTheme()
                ? new PrimerDark().getUserAgentStylesheet()
                : new CupertinoLight().getUserAgentStylesheet());
        String cssPath = cfg.isDarkTheme() ? "/styles/cybershield-dark.css" : "/styles/cybershield-light.css";
        var cssUrl = OnboardingWizard.class.getResource(cssPath);
        if (cssUrl != null) sc.getStylesheets().add(cssUrl.toExternalForm());
        dialog.setScene(sc);
        dialog.showAndWait();
        return startDemo.get();
    }
}
