package com.cybershield.view;

import javafx.scene.Node;
import javafx.scene.layout.StackPane;
import javafx.scene.paint.Color;
import javafx.scene.shape.SVGPath;
import javafx.scene.shape.StrokeLineCap;
import javafx.scene.shape.StrokeLineJoin;

public final class UiIcons {

    private UiIcons() {
    }

    public static Node outline(String svgPathData, double size, String styleClass) {
        SVGPath path = new SVGPath();
        path.setContent(svgPathData);
        path.setFill(Color.TRANSPARENT);
        path.setStroke(Color.web("#A0A5AF"));
        path.setStrokeWidth(1.65);
        path.setStrokeLineCap(StrokeLineCap.ROUND);
        path.setStrokeLineJoin(StrokeLineJoin.ROUND);
        if (styleClass != null && !styleClass.isBlank()) {
            path.getStyleClass().add(styleClass);
        }
        double scale = size / 24.0;
        path.setScaleX(scale);
        path.setScaleY(scale);
        StackPane box = new StackPane(path);
        box.setMinSize(size, size);
        box.setPrefSize(size, size);
        box.setMaxSize(size, size);
        return box;
    }

    public static Node brandMark(double size) {
        return outline("M12 3 L19 6 V11.5 C19 16 15.9 19.8 12 21 C8.1 19.8 5 16 5 11.5 V6 Z M12 8 V14 M9.5 11 H14.5",
                size, "brand-icon-stroke");
    }

    public static Node overview() {
        return outline("M3 3 H10 V10 H3 Z M14 3 H21 V10 H14 Z M3 14 H10 V21 H3 Z M14 14 H21 V21 H14 Z", 16, "nav-icon");
    }

    public static Node liveEvents() {
        return outline("M3 12 H7 L10 5 L14 19 L17 12 H21", 16, "nav-icon");
    }

    public static Node network() {
        return outline("M12 4 A2 2 0 1 0 12 8 A2 2 0 1 0 12 4 M6 16 A2 2 0 1 0 6 20 A2 2 0 1 0 6 16 M18 16 A2 2 0 1 0 18 20 A2 2 0 1 0 18 16 M11 8 L7 16 M13 8 L17 16 M8 18 H16", 16, "nav-icon");
    }

    public static Node devices() {
        return outline("M4 5 H20 V15 H4 Z M8 19 H16 M12 15 V19", 16, "nav-icon");
    }

    public static Node threats() {
        return outline("M12 3 L19 6 V11.5 C19 16 15.9 19.8 12 21 C8.1 19.8 5 16 5 11.5 V6 Z M12 9 V13 M12 16 H12.01", 16, "nav-icon");
    }

    public static Node incidents() {
        return outline("M10.3 4.3 L2.6 18 A2 2 0 0 0 4.3 21 H19.7 A2 2 0 0 0 21.4 18 L13.7 4.3 A2 2 0 0 0 10.3 4.3 Z M12 9 V13 M12 17 H12.01", 16, "nav-icon");
    }

    public static Node rules() {
        return outline("M4 6 H20 M4 12 H14 M4 18 H18 M18 10 L21 12 L18 14", 16, "nav-icon");
    }

    public static Node intelligence() {
        return outline("M12 3 A7 7 0 0 0 7 15.3 V18 H17 V15.3 A7 7 0 0 0 12 3 Z M9 21 H15", 16, "nav-icon");
    }

    public static Node threads() {
        return outline("M6 4 V20 M12 4 V20 M18 4 V20 M4 9 H8 M10 15 H14 M16 11 H20", 16, "nav-icon");
    }

    public static Node performance() {
        return outline("M4 19 H20 M6 16 V11 M11 16 V7 M16 16 V13 M20 16 V9", 16, "nav-icon");
    }

    public static Node diagnostics() {
        return outline("M12 12 M4 12 A8 8 0 1 0 20 12 A8 8 0 1 0 4 12 M12 8 V12 L15 14", 16, "nav-icon");
    }

    public static Node reports() {
        return outline("M6 3 H15 L19 7 V21 H6 Z M14 3 V8 H19 M9 13 H16 M9 17 H14", 16, "nav-icon");
    }

    public static Node settings() {
        return outline("M12 9 A3 3 0 1 0 12 15 A3 3 0 1 0 12 9 M19.4 15 A1.6 1.6 0 0 0 19.7 16.8 L19.8 16.9 A2 2 0 1 1 17 19.7 L16.9 19.6 A1.6 1.6 0 0 0 15 19.4 A1.6 1.6 0 0 0 14 20.9 V21 A2 2 0 1 1 10 21 V20.9 A1.6 1.6 0 0 0 9 19.4 A1.6 1.6 0 0 0 7.2 19.7 L7.1 19.8 A2 2 0 1 1 4.3 17 L4.4 16.9 A1.6 1.6 0 0 0 4.6 15 A1.6 1.6 0 0 0 3.1 14 H3 A2 2 0 1 1 3 10 H3.1 A1.6 1.6 0 0 0 4.6 9 A1.6 1.6 0 0 0 4.3 7.2 L4.2 7.1 A2 2 0 1 1 7 4.3 L7.1 4.4 A1.6 1.6 0 0 0 9 4.6 A1.6 1.6 0 0 0 10 3.1 V3 A2 2 0 1 1 14 3 V3.1 A1.6 1.6 0 0 0 15 4.6 A1.6 1.6 0 0 0 16.8 4.3 L16.9 4.2 A2 2 0 1 1 19.7 7 L19.6 7.1 A1.6 1.6 0 0 0 19.4 9 A1.6 1.6 0 0 0 20.9 10 H21 A2 2 0 1 1 21 14 H20.9 A1.6 1.6 0 0 0 19.4 15 Z", 16, "nav-icon");
    }

    public static Node search() {
        return outline("M11 4 A7 7 0 1 0 11 18 A7 7 0 1 0 11 4 M20 20 L16 16", 15, "header-icon");
    }

    public static Node bell() {
        return outline("M18 8 A6 6 0 0 0 6 8 C6 15 3 17 3 17 H21 C21 17 18 15 18 8 M13.7 21 A2 2 0 0 1 10.3 21", 16, "header-icon");
    }

    public static Node sidebarToggle() {
        return outline("M4 5 H20 V19 H4 Z M9 5 V19", 16, "header-icon");
    }

    public static Node close() {
        return outline("M6 6 L18 18 M18 6 L6 18", 14, "header-icon");
    }
}
