# Changelog

## [1.1.0] - 2027-01-02
### Added
- **3D True Red & Carbon Black UI Redesign**: Interactive JavaFX 3D `CyberCore3DView` (drag-to-orbit red threat core inside translucent cyan shield crystal), mouse-tilt KPI cards (`PACKET_STREAM`, `NEURAL_RECON`, `BREACH_ALERTS`), dual-tone red/cyan hex packet rain hero deck, quick Light/Dark header toggle, and full stylesheet parity (`cybershield-dark.css` / `cybershield-light.css`).
- **Exceptions Package (`com.cybershield.exceptions`)**: Added `CyberShieldException`, `DatabaseAccessException`, `InvalidQueueCapacityException`, and `ThreatValidationException`.
- **OOP & Collections Refactors**: Added `AbstractThreatDetector` (template method pattern) and `CollectionRegistry` (`ArrayList`, `HashSet` set ops & `Iterator`, `TreeSet`, `HashMap`, O(n) vs O(1) benchmark).
- **Streams Parts 1–2 (`com.cybershield.streams.StreamAnalyticsService`)**: Added `distinct`, `skip`/`limit` pagination, `peek` pipeline tracing, `forEach`, `min`/`max`/`average`, `ifPresent`, `findFirst`/`findAny`, `anyMatch`/`allMatch`/`noneMatch`, `groupingBy` + `averagingDouble`, `RiskSummary` object `reduce`, plus `@FunctionalInterface` filters and `Comparator` lambda sorting.
- **Threads Parts 1–4 (`com.cybershield.threads`)**: Added `CustomTaskThreadPool` (manual `ArrayBlockingQueue` pool), `EventHandoffChannel` (`synchronized` counter, `wait`/`notify` 1-slot handoff, `notifyAll` barrier, `synchronized(map)` check-then-act on `ConcurrentHashMap`), and `SecureLockCoordinator` (fair `ReentrantLock`, `lockInterruptibly`, dual `Condition` targeted `signal()`, `tryLock` deadlock avoidance); extended `ThreadPoolManager` (`executeWorker`, `submitRunnableFuture`, `invokeAnyCallable`), `PerimeterGatekeeper` (bulk permits, `executeWithPermit`, dual-semaphore `PhaseAlternator`), and `ThreadMonitorService` (`Thread.State` lifecycle summary).
- **Tests & CI**: Added `CourseConceptsTest` (5 tests) and `ThreadsAndStreamsCourseTest` (5 tests) — **40/40 JUnit 5 tests passing** on both Ubuntu and Windows GitHub Actions CI.

### Changed
- Split `com.cybershield.analytics.StreamAnalyticsService` into dedicated package `com.cybershield.streams`.
- Moved all concurrency classes from `com.cybershield.concurrency` into dedicated package `com.cybershield.threads` and removed the empty `concurrency` package.
- Removed duplicate method/interface declarations in `StreamAnalyticsService` flagged by GitHub Actions CI, squash-merged PR #1 into `main` (`4b40cc2`).

## [1.0.0] - 2026-12-29
### Added
- **Phase 7 (Production Release)**: Custom PNG/ICO branding, Splash Screen, French/English Onboarding Wizard (`ResourceBundle`), `AppDataManager` (separated user data, rotating logs, config backup/restore), `CrashRecoveryManager`, `VersionInfo`, About page, `jpackage` standalone Windows EXE + Portable bundle, Windows Install/Uninstall scripts, and GitHub Actions CI.
- **Phase 5 (Reliability & Performance)**: `InputValidator` (IPv4 & path-traversal protection), SQLite indexes + backup/restore + retention, `ErrorTracker`, `ThreadMXBean` deadlock detection, `StressTestService` (up to 5M events), `MapsBenchmarkService`, System Health page, and JaCoCo coverage.
- **Phase 4 (Enterprise SOC UI)**: Collapsible sidebar, Full-Screen mode (`F11`), Interactive Network Topology (Zoom/Pan/Drag), Global Threat Map (simulated), Incident Workspace, Paginated Event Explorer, Notification Center, PDFBox Reporting Center, and Presentation Mode.
- **Phase 3 (AI & ML)**: `FeatureExtractor`, `StatisticalAnomalyDetector`, `LogisticRegressionModel`, `NaiveBayesModel`, `HybridDetectionEngine`, `DeviceBehavioralProfile`, `IncidentCorrelationEngine`, `AutomatedResponseEngine`, and Rule-Based `SecurityAssistantService`.
- **Phase 1–2 (Core Engine)**: Producer-Consumer `BoundedEventQueue`, `PerimeterGatekeeper` (`Semaphore` + `LongAdder`), `EventProcessingEngine` (`ConcurrentHashMap`, `TreeMap`, `ReentrantLock`), `StreamAnalyticsService`, SQLite WAL persistence, and Pac-Man Terminal SOC.
