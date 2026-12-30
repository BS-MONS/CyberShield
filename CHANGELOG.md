# Changelog

## [1.0.0] - 2026-12-29
### Added
- **Phase 7 (Production Release)**: Custom PNG/ICO branding, Splash Screen, French/English Onboarding Wizard (`ResourceBundle`), `AppDataManager` (separated user data, rotating logs, config backup/restore), `CrashRecoveryManager`, `VersionInfo`, About page, `jpackage` standalone Windows EXE + Portable bundle, Windows Install/Uninstall scripts, and GitHub Actions CI.
- **Phase 5 (Reliability & Performance)**: `InputValidator` (IPv4 & path-traversal protection), SQLite indexes + backup/restore + retention, `ErrorTracker`, `ThreadMXBean` deadlock detection, `StressTestService` (up to 5M events), `MapsBenchmarkService`, System Health page, and JaCoCo coverage.
- **Phase 4 (Enterprise SOC UI)**: Collapsible sidebar, Full-Screen mode (`F11`), Interactive Network Topology (Zoom/Pan/Drag), Global Threat Map (simulated), Incident Workspace, Paginated Event Explorer, Notification Center, PDFBox Reporting Center, and Presentation Mode.
- **Phase 3 (AI & ML)**: `FeatureExtractor`, `StatisticalAnomalyDetector`, `LogisticRegressionModel`, `NaiveBayesModel`, `HybridDetectionEngine`, `DeviceBehavioralProfile`, `IncidentCorrelationEngine`, `AutomatedResponseEngine`, and Rule-Based `SecurityAssistantService`.
- **Phase 1–2 (Core Engine)**: Producer-Consumer `BoundedEventQueue`, `PerimeterGatekeeper` (`Semaphore` + `LongAdder`), `EventProcessingEngine` (`ConcurrentHashMap`, `TreeMap`, `ReentrantLock`), `StreamAnalyticsService`, SQLite WAL persistence, and Pac-Man Terminal SOC.
