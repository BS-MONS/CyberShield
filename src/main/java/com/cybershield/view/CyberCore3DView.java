package com.cybershield.view;

import com.cybershield.model.SimulationState;
import javafx.animation.AnimationTimer;
import javafx.scene.AmbientLight;
import javafx.scene.Group;
import javafx.scene.PerspectiveCamera;
import javafx.scene.PointLight;
import javafx.scene.SceneAntialiasing;
import javafx.scene.SubScene;
import javafx.scene.layout.StackPane;
import javafx.scene.paint.Color;
import javafx.scene.paint.PhongMaterial;
import javafx.scene.shape.Box;
import javafx.scene.shape.Cylinder;
import javafx.scene.shape.Sphere;
import javafx.scene.transform.Rotate;

import java.util.ArrayList;
import java.util.List;

/**
 * Hardware-accelerated interactive 3D Cyber Defense Core for the Overview hero deck.
 * Reacts in real time to simulation state, event throughput, threat count, and theme.
 */
public class CyberCore3DView extends StackPane {

    private final Group root3D = new Group();
    private final Group corePivot = new Group();
    private final Group ringA = new Group();
    private final Group ringB = new Group();
    private final Group ringC = new Group();
    private final Group nodeOrbit = new Group();

    private final Rotate userRotateX = new Rotate(-18, Rotate.X_AXIS);
    private final Rotate userRotateY = new Rotate(24, Rotate.Y_AXIS);
    private final Rotate spinY = new Rotate(0, Rotate.Y_AXIS);
    private final Rotate ringARot = new Rotate(0, Rotate.Z_AXIS);
    private final Rotate ringBRot = new Rotate(0, Rotate.Y_AXIS);
    private final Rotate ringCRot = new Rotate(0, Rotate.X_AXIS);
    private final Rotate orbitRot = new Rotate(0, Rotate.Y_AXIS);

    private final PhongMaterial coreMat = new PhongMaterial();
    private final PhongMaterial shellMat = new PhongMaterial();
    private final PhongMaterial ringAMat = new PhongMaterial();
    private final PhongMaterial ringBMat = new PhongMaterial();
    private final PhongMaterial ringCMat = new PhongMaterial();
    private final List<PhongMaterial> threatNodeMats = new ArrayList<>();
    private final PointLight keyLight = new PointLight();
    private final PointLight rimLight = new PointLight();
    private final AmbientLight ambientLight = new AmbientLight();

    private double dragAnchorX;
    private double dragAnchorY;
    private double baseAngleX;
    private double baseAngleY;

    private volatile double speedFactor = 0.6;
    private volatile int threatLevel = 0; // 0 = calm, 1 = elevated, 2 = critical
    private volatile boolean darkTheme = true;

    private final AnimationTimer timer;
    private long lastNanos = 0;
    private double phase = 0;

    public CyberCore3DView(double width, double height) {
        setMinSize(width, height);
        setPrefSize(width, height);
        setMaxSize(width, height);
        setPickOnBounds(true);

        buildScene3D();
        applyPalette(true);

        SubScene subScene = new SubScene(root3D, width, height, true, SceneAntialiasing.BALANCED);
        subScene.setFill(Color.TRANSPARENT);

        PerspectiveCamera camera = new PerspectiveCamera(true);
        camera.setNearClip(0.1);
        camera.setFarClip(1000.0);
        camera.setFieldOfView(36);
        camera.setTranslateZ(-270);
        subScene.setCamera(camera);

        getChildren().add(subScene);

        setOnMousePressed(e -> {
            dragAnchorX = e.getSceneX();
            dragAnchorY = e.getSceneY();
            baseAngleX = userRotateX.getAngle();
            baseAngleY = userRotateY.getAngle();
        });
        setOnMouseDragged(e -> {
            double dx = e.getSceneX() - dragAnchorX;
            double dy = e.getSceneY() - dragAnchorY;
            userRotateY.setAngle(baseAngleY + dx * 0.6);
            userRotateX.setAngle(Math.max(-75, Math.min(75, baseAngleX - dy * 0.6)));
        });

        setStyle("-fx-cursor: hand;");

        timer = new AnimationTimer() {
            @Override
            public void handle(long now) {
                if (lastNanos == 0) {
                    lastNanos = now;
                    return;
                }
                double dt = Math.min(0.05, (now - lastNanos) / 1_000_000_000.0);
                lastNanos = now;
                phase += dt * (1.2 + speedFactor * 0.8);

                double base = 24.0 * speedFactor;
                spinY.setAngle((spinY.getAngle() + dt * base * 0.9) % 360);
                ringARot.setAngle((ringARot.getAngle() + dt * (base + 14)) % 360);
                ringBRot.setAngle((ringBRot.getAngle() - dt * (base * 0.85 + 10)) % 360);
                ringCRot.setAngle((ringCRot.getAngle() + dt * (base * 1.15 + 18)) % 360);
                orbitRot.setAngle((orbitRot.getAngle() + dt * (base * 1.4 + 22)) % 360);

                double pulse = 1.0 + Math.sin(phase * 2.2) * (threatLevel == 2 ? 0.09 : 0.045);
                corePivot.setScaleX(pulse);
                corePivot.setScaleY(pulse);
                corePivot.setScaleZ(pulse);
            }
        };
        timer.start();
    }

    private void buildScene3D() {
        // Inner glowing core orb
        Sphere innerCore = new Sphere(26);
        innerCore.setMaterial(coreMat);

        // Faceted cyber shield crystal cubes intersecting inside
        Box crystalA = new Box(42, 42, 42);
        crystalA.setMaterial(shellMat);
        crystalA.getTransforms().addAll(
                new Rotate(45, Rotate.X_AXIS),
                new Rotate(45, Rotate.Y_AXIS)
        );
        Box crystalB = new Box(36, 36, 36);
        crystalB.setMaterial(shellMat);
        crystalB.getTransforms().addAll(
                new Rotate(35, Rotate.X_AXIS),
                new Rotate(22, Rotate.Z_AXIS)
        );

        corePivot.getChildren().addAll(innerCore, crystalA, crystalB);
        corePivot.getTransforms().add(spinY);

        // Three precision orbital rings
        ringA.getChildren().addAll(buildSegmentedRing(56, 1.5, 32, ringAMat));
        ringA.getTransforms().addAll(new Rotate(68, Rotate.X_AXIS), ringARot);

        ringB.getChildren().addAll(buildSegmentedRing(68, 1.25, 36, ringBMat));
        ringB.getTransforms().addAll(new Rotate(28, Rotate.X_AXIS), new Rotate(55, Rotate.Z_AXIS), ringBRot);

        ringC.getChildren().addAll(buildSegmentedRing(48, 1.15, 28, ringCMat));
        ringC.getTransforms().addAll(new Rotate(-58, Rotate.Z_AXIS), ringCRot);

        // Orbiting telemetry & threat nodes
        int nodeCount = 6;
        for (int i = 0; i < nodeCount; i++) {
            double angle = (2 * Math.PI / nodeCount) * i;
            double radius = (i % 2 == 0) ? 58 : 70;
            PhongMaterial mat = new PhongMaterial();
            threatNodeMats.add(mat);
            Sphere node = new Sphere(i % 2 == 0 ? 4.4 : 3.4);
            node.setMaterial(mat);
            node.setTranslateX(Math.cos(angle) * radius);
            node.setTranslateZ(Math.sin(angle) * radius);
            node.setTranslateY((i % 3 - 1) * 18);
            nodeOrbit.getChildren().add(node);
        }
        nodeOrbit.getTransforms().add(orbitRot);

        Group assembly = new Group(corePivot, ringA, ringB, ringC, nodeOrbit);
        assembly.getTransforms().addAll(userRotateX, userRotateY);

        keyLight.setTranslateX(-140);
        keyLight.setTranslateY(-110);
        keyLight.setTranslateZ(-190);

        rimLight.setTranslateX(140);
        rimLight.setTranslateY(110);
        rimLight.setTranslateZ(-120);

        root3D.getChildren().addAll(assembly, ambientLight, keyLight, rimLight);
    }

    private List<Cylinder> buildSegmentedRing(double radius, double thickness, int segments, PhongMaterial mat) {
        List<Cylinder> list = new ArrayList<>(segments);
        double segLen = (2.0 * Math.PI * radius / segments) * 1.06;
        for (int i = 0; i < segments; i++) {
            double angleRad = (2.0 * Math.PI * i) / segments;
            double angleDeg = Math.toDegrees(angleRad);
            Cylinder seg = new Cylinder(thickness, segLen, 6);
            seg.setMaterial(mat);
            seg.setTranslateX(Math.cos(angleRad) * radius);
            seg.setTranslateY(Math.sin(angleRad) * radius);
            seg.getTransforms().add(new Rotate(angleDeg, Rotate.Z_AXIS));
            list.add(seg);
        }
        return list;
    }

    public void updateState(SimulationState state, double eventsPerSec, long activeThreats, boolean dark) {
        if (dark != this.darkTheme) {
            this.darkTheme = dark;
            applyPalette(dark);
        }

        double rateBoost = Math.min(2.6, eventsPerSec / 600.0);
        this.speedFactor = switch (state) {
            case RUNNING -> 1.0 + rateBoost;
            case PAUSED -> 0.25;
            case STOPPED -> 0.55;
        };

        int newThreat = activeThreats >= 10 ? 2 : (activeThreats > 0 ? 1 : 0);
        if (newThreat != this.threatLevel) {
            this.threatLevel = newThreat;
            applyPalette(this.darkTheme);
        }
    }

    private void applyPalette(boolean dark) {
        // Core = Pure Blood Red Attack Energy; Outer Shield & Ring B = Ice-Cyan CyberShield Defense
        Color threatCore = dark ? Color.web("#DC2626") : Color.web("#B91C1C");
        Color shieldCyan = dark ? Color.web("#38BDF8") : Color.web("#0284C7");
        Color accent = switch (threatLevel) {
            case 2 -> Color.web("#FF1E1E");
            case 1 -> Color.web("#F59E0B");
            default -> Color.web("#10B981");
        };

        coreMat.setDiffuseColor(threatCore);
        coreMat.setSpecularColor(Color.WHITE);
        coreMat.setSpecularPower(56);

        shellMat.setDiffuseColor(dark ? Color.web("#0284C7", 0.30) : Color.web("#0284C7", 0.24));
        shellMat.setSpecularColor(Color.web("#E0F2FE", 0.92));
        shellMat.setSpecularPower(70);

        ringAMat.setDiffuseColor(threatCore);
        ringAMat.setSpecularColor(Color.WHITE);

        ringBMat.setDiffuseColor(shieldCyan);
        ringBMat.setSpecularColor(Color.WHITE);

        ringCMat.setDiffuseColor(accent);
        ringCMat.setSpecularColor(Color.WHITE);

        for (int i = 0; i < threatNodeMats.size(); i++) {
            PhongMaterial m = threatNodeMats.get(i);
            m.setDiffuseColor(i % 2 == 0 ? threatCore : shieldCyan);
            m.setSpecularColor(Color.WHITE);
            m.setSpecularPower(44);
        }

        ambientLight.setColor(dark ? Color.web("#262626") : Color.web("#94A3B8"));
        keyLight.setColor(Color.WHITE);
        rimLight.setColor(dark ? Color.web("#7DD3FC") : Color.web("#BAE6FD"));
    }

    public void dispose() {
        timer.stop();
    }
}
