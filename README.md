# CyberShield — Enterprise Real-Time Cybersecurity Threat Detection System

A professional Java 21 + JavaFX 21 Security Operations Center (SOC) application featuring an interactive **3D Red & Carbon Black UI**, **Java Streams API**, **Maps & Collections**, **Multithreading / Concurrency**, **Hybrid AI/ML Anomaly Detection**, and **SQLite WAL Persistence**.

## Quick Start

```powershell
# Run all 40 JUnit 5 tests & generate JaCoCo code coverage report
mvn clean test

# Launch the CyberShield Enterprise SOC (JavaFX GUI)
mvn javafx:run

# Or launch the Pac-Man Arcade Terminal SOC
java -jar target\cybershield-1.0.0.jar
```

## Recent Architecture Updates (`v1.1.0`)

- **3D True Red & Carbon Black Theme**: Interactive JavaFX 3D `CyberCore3DView` (threat core inside translucent cyan defense crystal), mouse-tilt KPI cards, dual-tone hex packet rain, and full Dark/Light parity (`cybershield-dark.css` / `cybershield-light.css`).
- **Dedicated Packages**: Separated `com.cybershield.streams` (`StreamAnalyticsService`), `com.cybershield.threads` (`BoundedEventQueue`, `CustomTaskThreadPool`, `ErrorTracker`, `EventHandoffChannel`, `PerimeterGatekeeper`, `SecureLockCoordinator`, `ThreadMonitorService`, `ThreadPoolManager`), and `com.cybershield.exceptions`.
- **Advanced Java Course Concepts (EMSI)**: Applied OOP (`AbstractThreatDetector`), Collections (`CollectionRegistry`), `@FunctionalInterface` lambdas & `Comparator` sorting, complete Streams Parts 1–2 API, and Threads Parts 1–4 concurrency patterns (`synchronized`, `wait`/`notify`/`notifyAll`, `ReentrantLock`/`Condition`, `tryLock`, `Semaphore`, `ExecutorService`/`Callable`/`Future`).
- **Verified CI & Tests**: **40/40 JUnit 5 tests passing** (added `CourseConceptsTest` and `ThreadsAndStreamsCourseTest`) with green GitHub Actions CI on Ubuntu and Windows.

## Academic Deliverables (`docs/`)

- [CyberShield_Rapport.docx](docs/CyberShield_Rapport.docx) & [CyberShield_Rapport.pdf](docs/CyberShield_Rapport.pdf) — Complete 6-chapter French engineering report
- [CyberShield_Presentation.pptx](docs/CyberShield_Presentation.pptx) — 18-slide dark-navy & cyan presentation deck
- [CyberShield_Guide_Utilisateur.pdf](docs/CyberShield_Guide_Utilisateur.pdf) — French user guide
- [CyberShield_Documentation_Technique.pdf](docs/CyberShield_Documentation_Technique.pdf) — Technical documentation & concept-to-code traceability table
- [CyberShield_Soutenance.pdf](docs/CyberShield_Soutenance.pdf) — 15-minute oral presentation script & live demonstration scenario
- [CyberShield_Questions_Jury.pdf](docs/CyberShield_Questions_Jury.pdf) — 50 technical Jury Q&A grounded in the source code
- `docs/uml/` — 10 editable Mermaid (`.mmd`) UML diagrams & rendered `.png` diagrams
- `docs/charts/` — Measured performance & JaCoCo coverage charts
- [DOCUMENTATION_TECHNIQUE.md](DOCUMENTATION_TECHNIQUE.md) — Markdown technical reference
