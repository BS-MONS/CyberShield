package com.cybershield.controller;

import com.cybershield.model.DashboardSnapshot;
import com.cybershield.service.CyberShieldService;
import com.cybershield.util.ReportGeneratorService;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TextArea;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;

import java.nio.file.Path;

public class ReportingCenterController implements DashboardPage {

    private final CyberShieldService service;
    private final VBox root;
    private final TextArea previewArea = new TextArea();

    public ReportingCenterController(CyberShieldService service) {
        this.service = service;
        this.root = buildView();
    }

    private VBox buildView() {
        VBox container = new VBox(14);
        container.setFillWidth(true);

        Label title = new Label("Executive Reporting Center");
        title.getStyleClass().add("page-title");
        Label subtitle = new Label("Preview and export comprehensive SOC reports in PDF, CSV, and JSON formats");
        subtitle.getStyleClass().add("page-subtitle");

        Button refreshBtn = new Button("Refresh Preview");
        refreshBtn.getStyleClass().add("btn-secondary");
        refreshBtn.setOnAction(e -> previewArea.setText(ReportGeneratorService.buildExecutiveSummaryText(service)));

        Button pdfBtn = new Button("Export PDF Report");
        pdfBtn.getStyleClass().add("btn-danger");
        pdfBtn.setOnAction(e -> exportPdf());

        Button csvBtn = new Button("Export CSV Report");
        csvBtn.getStyleClass().add("btn-success");
        csvBtn.setOnAction(e -> exportCsv());

        Button jsonBtn = new Button("Export JSON Report");
        jsonBtn.getStyleClass().add("btn-primary");
        jsonBtn.setOnAction(e -> exportJson());

        HBox bar = new HBox(12, refreshBtn, pdfBtn, csvBtn, jsonBtn);
        bar.setAlignment(Pos.CENTER_LEFT);
        bar.getStyleClass().add("card");

        previewArea.setEditable(false);
        previewArea.setStyle("-fx-font-family: 'Consolas', monospace; -fx-font-size: 12px;");
        VBox.setVgrow(previewArea, Priority.ALWAYS);

        container.getChildren().addAll(new VBox(3, title, subtitle), bar, previewArea);
        return container;
    }

    private void exportPdf() {
        try {
            Path p = Path.of("cybershield-executive-report.pdf");
            ReportGeneratorService.exportPdfReport(p, service);
            new Alert(Alert.AlertType.INFORMATION, "PDF Report saved to:\n" + p.toAbsolutePath()).showAndWait();
        } catch (Exception ex) {
            new Alert(Alert.AlertType.ERROR, "PDF Export failed: " + ex.getMessage()).showAndWait();
        }
    }

    private void exportCsv() {
        try {
            Path ev = Path.of("cybershield-events.csv");
            Path al = Path.of("cybershield-alerts-report.csv");
            service.exportCsvReport(ev, al);
            new Alert(Alert.AlertType.INFORMATION, "CSV Reports saved to:\n" + ev.toAbsolutePath() + "\n" + al.toAbsolutePath()).showAndWait();
        } catch (Exception ex) {
            new Alert(Alert.AlertType.ERROR, "CSV Export failed: " + ex.getMessage()).showAndWait();
        }
    }

    private void exportJson() {
        try {
            Path p = Path.of("cybershield-executive-report.json");
            ReportGeneratorService.exportJsonReport(p, service);
            new Alert(Alert.AlertType.INFORMATION, "JSON Report saved to:\n" + p.toAbsolutePath()).showAndWait();
        } catch (Exception ex) {
            new Alert(Alert.AlertType.ERROR, "JSON Export failed: " + ex.getMessage()).showAndWait();
        }
    }

    @Override
    public Node getView() {
        return root;
    }

    @Override
    public void refresh(DashboardSnapshot snapshot) {
        if (previewArea.getText().isEmpty()) {
            previewArea.setText(ReportGeneratorService.buildExecutiveSummaryText(service));
        }
    }
}
