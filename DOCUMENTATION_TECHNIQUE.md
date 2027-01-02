# CyberShield — Documentation Technique (FR)

## 1. Objectifs du projet

**CyberShield** est un système de détection d'intrusions et de surveillance cybersécurité en temps réel (inspiré d'un *Security Operations Center* — SOC). Conçu en **Java 21** avec **JavaFX** et **SQLite**, il simule un réseau d'ordinateurs virtuels générant du trafic synthétique (normal et malveillant), analyse les événements en flux continu, calcule un score de risque dynamique (0 à 100), génère des alertes automatisées et permet le blocage d'adresses IP suspectes.

Ce projet démontre la maîtrise avancée de trois piliers fondamentaux de Java :
1. **L'API Java Streams** : traitement déclaratif, agrégations statistiques, classement et parallélisme.
2. **Les Maps et Collections** : structures spécialisées (`HashMap`, `ConcurrentHashMap`, `TreeMap`, `LinkedHashMap`) et opérations atomiques (`computeIfAbsent`, `merge`, `compute`).
3. **La programmation concurrente et le Multithreading** : architecture Producteur-Consommateur sûre face aux *race conditions*, *deadlocks* et fuites mémoire.

> **Avertissement éthique** : Tout le trafic généré est purement synthétique (plages IP privées RFC 1918 : `192.168.x.x`, `172.16.x.x`, `10.0.x.x`). Aucun scan réseau réel ni modification du pare-feu système n'est effectué.

---

## 2. Architecture du système

L'architecture suit les principes **SOLID**, l'encapsulation et la séparation des responsabilités (*Separation of Concerns*) à travers 15 packages dédiés :

| Package | Rôle |
|---|---|
| `com.cybershield.model` | Modèles de données immuables et énumérations (`NetworkEvent`, `SecurityAlert`, `BlockedIpEntry`, `ThreatSeverity`, `EventType`, `DashboardSnapshot`, `BenchmarkResult`). |
| `com.cybershield.config` | Configuration centralisée (`SecurityConfig`) adossée à une `HashMap` et protégée par `ReentrantReadWriteLock`. |
| `com.cybershield.exceptions` | Hiérarchie d'exceptions personnalisées (`CyberShieldException`, `DatabaseAccessException`, `InvalidQueueCapacityException`, `ThreatValidationException`). |
| `com.cybershield.simulation` | Simulateur réseau (`NetworkSimulator`, `VirtualHostTask`) générant des événements normaux et des attaques synthétiques. |
| `com.cybershield.threads` | Concurrence avancée (`BoundedEventQueue`, `CustomTaskThreadPool`, `ErrorTracker`, `EventHandoffChannel`, `PerimeterGatekeeper`, `SecureLockCoordinator`, `ThreadMonitorService`, `ThreadPoolManager`). |
| `com.cybershield.streams` | Service analytique dédié (`StreamAnalyticsService`) couvrant l'intégralité de l'API Java Streams (Parts 1 & 2) et les interfaces fonctionnelles / lambdas. |
| `com.cybershield.detection` | Règles de détection (`ThreatDetector`, `AbstractThreatDetector`, `FailedAuthDetector`, `AbnormalTrafficDetector`, `UnusualAccessDetector`, `RiskScoringEngine`). |
| `com.cybershield.ai` | Détection hybride (`HybridDetectionEngine`), profilage comportemental, ML local (Régression Logistique, Naive Bayes), corrélation d'incidents et assistant analytique. |
| `com.cybershield.engine` | Moteur consommateur (`EventProcessingEngine`) orchestrant l'analyse, les Maps concurrentes, l'historique `TreeMap` et les alertes. |
| `com.cybershield.analytics` | Registre de collections (`CollectionRegistry`), laboratoire de performance (`PerformanceLabService`), stress test (`StressTestService`) et benchmark de Maps (`MapsBenchmarkService`). |
| `com.cybershield.repository` | Persistance SQLite en mode WAL (`DatabaseManager`, `EventRepository`, `AlertRepository`, `BlockedIpRepository`). |
| `com.cybershield.service` | Façade applicative (`CyberShieldService`, `NotificationService`, `PresentationModeService`) unifiant simulation, détection, analytique et persistance. |
| `com.cybershield.controller` | Contrôleurs des écrans JavaFX (`OverviewController`, `LiveMonitorController`, `NetworkTopologyController`, `GlobalThreatMapController`, `ThreatManagementController`, `IncidentWorkspaceController`, `EventExplorerController`, `ThreadMonitorController`, `SystemHealthController`, `AnalyticsController`, `MlLabController`, `ReportingCenterController`, `NotificationCenterController`, `PresentationModeController`, `SettingsController`). |
| `com.cybershield.view` | Interface graphique JavaFX (`MainApp`, `Launcher`, `CyberCore3DView`, `ConsoleApp`, `OnboardingWizard`, `UiIcons`) et thèmes **True Red & Carbon Black 3D** (`cybershield-dark.css` / `cybershield-light.css`). |
| `com.cybershield.util` | Utilitaires (`IpGenerator`, `TimeUtils`, `CsvExporter`, `InputValidator`, `CrashRecoveryManager`, `ReportGeneratorService`, `GeoLocationUtil`, `VersionInfo`). |

### Patrons de conception (Design Patterns) appliqués
- **Producer-Consumer** : découplage entre la génération réseau (`VirtualHostTask`) et l'analyse (`EventProcessingEngine`) via `BoundedEventQueue`.
- **Strategy** : interface `ThreatDetector` permettant d'ajouter ou modifier des règles de détection sans altérer `RiskScoringEngine`.
- **Facade** : `CyberShieldService` simplifie l'accès au système complet pour les contrôleurs JavaFX et les tests JUnit.
- **Repository** : abstraction complète de l'accès SQLite derrière `EventRepository`, `AlertRepository` et `BlockedIpRepository`.

---

## 3. Diagramme de classes UML

```mermaid
classDiagram
    class CyberShieldService {
        -SecurityConfig config
        -BoundedEventQueue eventQueue
        -ThreadPoolManager threadPoolManager
        -EventProcessingEngine processingEngine
        -NetworkSimulator networkSimulator
        -StreamAnalyticsService analyticsService
        +startSimulation()
        +pauseSimulation()
        +stopSimulation()
        +runStreamBenchmarkAsync(int) CompletableFuture~BenchmarkResult~
    }

    class NetworkSimulator {
        -List~Thread~ hostThreads
        -SimulationState state
        +start()
        +pause()
        +resume()
        +stop()
        +generateBurst(int) int
    }

    class VirtualHostTask {
        +run()
        +generateEvent(...) NetworkEvent
    }

    class BoundedEventQueue {
        -BlockingQueue~NetworkEvent~ queue
        -AtomicInteger enqueuedCount
        -AtomicInteger processedCount
        +offer(NetworkEvent) boolean
        +poll(long, TimeUnit) NetworkEvent
    }

    class EventProcessingEngine {
        -ConcurrentHashMap~String, IpActivityState~ ipActivityMap
        -ConcurrentHashMap~String, Long~ eventCountByIp
        -TreeMap~Instant, List~NetworkEvent~~ chronologicalHistory
        -ReentrantLock historyLock
        +processSingleEvent(NetworkEvent)
        +blockIp(String, String, int, boolean)
    }

    class RiskScoringEngine {
        -List~ThreatDetector~ detectors
        +assess(NetworkEvent, IpActivityState, SecurityConfig) DetectionResult
    }

    class ThreatDetector {
        <<interface>>
        +evaluate(NetworkEvent, IpActivityState, SecurityConfig) DetectionResult
    }

    class StreamAnalyticsService {
        +groupEventsByType(List) Map
        +partitionSuspiciousEvents(List) Map
        +topPayloadTags(List, int) LinkedHashMap
        +rankTopSuspiciousIps(List, int) LinkedHashMap
        +runStreamBenchmark(List) BenchmarkResult
    }

    CyberShieldService --> NetworkSimulator
    CyberShieldService --> EventProcessingEngine
    CyberShieldService --> StreamAnalyticsService
    CyberShieldService --> BoundedEventQueue
    NetworkSimulator --> VirtualHostTask
    VirtualHostTask --> BoundedEventQueue
    EventProcessingEngine --> BoundedEventQueue
    EventProcessingEngine --> RiskScoringEngine
    RiskScoringEngine --> ThreatDetector
```

---

## 4. Diagramme de séquence UML

```mermaid
sequenceDiagram
    participant Sim as VirtualHostTask (Producer Thread)
    participant Queue as BoundedEventQueue (BlockingQueue)
    participant Worker as EventProcessingEngine (Worker Thread)
    participant Detector as RiskScoringEngine
    participant DB as SQLite (CompletableFuture)
    participant UI as JavaFX (Platform.runLater)

    Sim->>Queue: offer(NetworkEvent, 50ms)
    Worker->>Queue: poll(100ms)
    Queue-->>Worker: NetworkEvent
    Worker->>Worker: ipActivityMap.computeIfAbsent(ip)
    Worker->>Detector: assess(event, ipState, config)
    Detector-->>Worker: DetectionResult(score, triggered)
    alt score >= autoBlockThreshold
        Worker->>Worker: blockIp(sourceIp)
    end
    Worker->>DB: runAsyncIo(() -> alertRepository.save(alert))
    UI->>Worker: captureDashboardSnapshot()
    Worker-->>UI: DashboardSnapshot (immuable)
```

---

## 5. Cycle de vie des threads

CyberShield gère explicitement plusieurs familles de threads nommés pour une observabilité totale dans l'onglet **Thread Monitor** :
1. **`CyberShield-Sim-N` (`Thread` + `Runnable`)** : créés lors de `NetworkSimulator.start()`.
   - `NEW` -> `RUNNABLE` : génération d'événements.
   - `TIMED_WAITING` / `WAITING` : `Thread.sleep()` entre événements ou `pauseMonitor.wait()` lors d'une mise en pause.
   - `TERMINATED` : lors de `stop()` via `interrupt()` et `join(500)`.
2. **`CyberShield-Worker-N` (`ExecutorService`)** : pool fixe de threads consommateurs lisant la `BoundedEventQueue`.
3. **`CyberShield-IO-N` (`ExecutorService` + `CompletableFuture`)** : écritures asynchrones SQLite et exécution des benchmarks `Callable`.
4. **`CyberShield-Sched-N` (`ScheduledExecutorService`)** : calcul périodique de la vitesse de traitement (événements/seconde) toutes les 1000 ms.
5. **`CyberShield-UI-Refresher` (`ScheduledExecutorService`)** : rafraîchissement de l'interface graphique toutes les 700 ms en délégant systématiquement les mutations UI à `Platform.runLater()`.

### Arrêt propre (*Graceful Shutdown*)
À la fermeture de l'application (`MainApp.stop()`), le simulateur interrompt ses producteurs, le moteur arrête ses boucles de consommation, puis `ThreadPoolManager.shutdown()` appelle `shutdown()`, `awaitTermination()`, et en dernier recours `shutdownNow()`.

---

## 6. Mécanismes de synchronisation

- **`BlockingQueue` (`ArrayBlockingQueue`)** : file bornée à 15 000 éléments empêchant la saturation mémoire (*OutOfMemoryError*) si les producteurs dépassent les consommateurs.
- **`AtomicInteger` et `AtomicLong`** : compteurs *lock-free* (`totalProcessedEvents`, `enqueuedCount`, `completedTasks`).
- **`ReentrantLock`** : protège l'accès concurrent au `TreeMap` chronologique et au buffer borné `recentEventsBuffer` dans `EventProcessingEngine`.
- **`ReentrantReadWriteLock`** : permet des lectures concurrentes rapides dans `SecurityConfig` tout en sérialisant les écritures de configuration.
- **`synchronized`** : utilisé sur `alertLock` pour l'historique d'alertes, sur `IpActivityState.recordEvent()` pour la fenêtre glissante des échecs d'authentification, et sur les écritures SQLite.
- **Prévention des *Deadlocks*** : aucun verrou imbriqué croisé ; les appels `CompletableFuture` vers SQLite sont toujours lancés *en dehors* des verrous `historyLock` et `alertLock`.

---

## 7. Utilisation des Maps et Collections

| Structure | Où | Rôle précis |
|---|---|---|
| **`HashMap<String, Object>`** | `SecurityConfig` | Stockage des paramètres de sécurité (seuils, taille du pool, vitesse). |
| **`ConcurrentHashMap`** | `EventProcessingEngine` | `ipActivityMap` (`computeIfAbsent`), `eventCountByIp` (`merge`), `eventTypeCounts` (`compute`), `blockedIps`. |
| **`TreeMap<Instant, List<NetworkEvent>>`** | `EventProcessingEngine` | Maintien de l'historique chronologique trié par horodatage. |
| **`LinkedHashMap`** | `StreamAnalyticsService` | Conservation de l'ordre décroissant pour le Top-N des IPs suspectes et des tags. |

---

## 8. Pipeline de traitement par Streams

Dans `StreamAnalyticsService`, toutes les opérations demandées sont exploitées sur les données réelles de simulation :
- **`filter()`** : isolation des événements suspects (`riskScore >= 30`, `isSuspicious()`).
- **`map()`** : extraction des octets transférés ou du score pondéré.
- **`flatMap()`** : aplatissement des listes `payloadTags` de chaque événement pour compter les vecteurs d'attaque (`brute-force`, `syn-scan`, `exfiltration`).
- **`reduce()`** : calcul du volume total d'octets suspects (`reduce(0L, Long::sum)`).
- **`sorted()`** : tri décroissant des adresses IP par risque cumulé.
- **`Collectors.groupingBy()`** : regroupement des événements par `EventType` et des alertes par `ThreatSeverity`.
- **`Collectors.partitioningBy()`** : séparation binaire entre trafic normal (`false`) et suspect (`true`).
- **`Collectors.toMap()`** : agrégation `IP -> Score cumulé` et construction de `LinkedHashMap`.
- **`parallelStream()`** : traitement parallèle multi-cœur comparé au flux séquentiel dans `runStreamBenchmark()`.

---

## 9. Comparaison de performance (Sequential vs Parallel Streams)

L'onglet **Thread Monitor** intègre un benchmark reproductible exécuté via `Callable<BenchmarkResult>` et `CompletableFuture` sur **au moins 10 000 événements** :
- Le flux séquentiel (`stream()`) traite les événements sur un seul thread.
- Le flux parallèle (`parallelStream()`) répartit la charge sur le `ForkJoinPool.commonPool()`.
- L'application mesure les temps exacts en nanosecondes (`System.nanoTime()`), affiche le facteur d'accélération (*Speedup*) et vérifie que le nombre de détections est strictement identique.

---

## 10. Instructions d'installation et d'exécution

### Prérequis
- **Java JDK 21** (`java -version`)
- **Apache Maven 3.9+** (`mvn -version`)

### Compilation et exécution des tests automatisés (JUnit 5)
```powershell
mvn clean test
```

### Lancement de l'application JavaFX
```powershell
mvn javafx:run
```

### Packaging en JAR exécutable
```powershell
mvn package
java -jar target/cybershield-1.0.0.jar
```


---

## 11. Phase 3 : Intelligence Artificielle et Sécurité Intelligente

### 11.1 Moteur de détection hybride (`HybridDetectionEngine`)
Le moteur hybride combine trois mécanismes complémentaires pour calculer un score de risque unifié de **0 à 100** :
1. **Détection par règles (`RiskScoringEngine`)** : seuils configurables (échecs d'authentification, volume anormal, scan de ports, corrélation multi-vecteurs).
2. **Détection statistique (`StatisticalAnomalyDetector`)** : calcule la moyenne $\mu_j$ et l'écart-type $\sigma_j$ de chaque caractéristique normale, puis évalue le **Z-score** agrégé :
   $$Z = \sqrt{\frac{1}{d} \sum_{j=1}^{d} \left(\frac{|x_j - \mu_j|}{\sigma_j}\right)^2}$$
   Le seuil adaptatif s'ajuste automatiquement à partir de la distribution observée.
3. **Apprentissage automatique (`LogisticRegressionModel` & `NaiveBayesModel`)** :
   - **Régression Logistique** : entraînée par descente de gradient avec régularisation $L_2$ et activation sigmoïde $\sigma(z) = \frac{1}{1 + e^{-z}}$.
   - **Naive Bayes Gaussien** : estime les probabilités a posteriori $P(C \mid X)$ en supposant une distribution gaussienne des caractéristiques par classe.

### 11.2 Profilage comportemental et corrélation d'incidents
- **`DeviceBehavioralProfile`** (stocké dans `ConcurrentHashMap`) : maintient une moyenne et variance en ligne (algorithme de **Welford**) pour le volume de trafic normal, les heures d'activité, les ports fréquents et l'historique des scores de risque analysés par **Java Streams**.
- **`IncidentCorrelationEngine`** : regroupe les alertes liées par adresse IP source en `SecurityIncident`s avec chronologie (*timeline*), déduplication du bruit d'alerte et priorisation par sévérité.
- **`AutomatedResponseEngine`** : applique des réponses automatisées dans l'environnement simulé (blocage temporaire d'IP, isolation temporaire d'appareil, augmentation de la sensibilité, restauration automatique après expiration).

### 11.3 Assistant de sécurité analytique (`SecurityAssistantService`)
L'assistant intégré est explicitement un **assistant analytique basé sur des règles** (sans LLM externe) : il interroge en temps réel les données réelles de `CyberShieldService` via l'API **Streams** (appareils à risque, IP bloquées, incidents, métriques d'évaluation ML) sans jamais fabriquer d'informations.

### 11.4 Laboratoire de Machine Learning (`MachineLearningLabService`)
Permet de générer des jeux de données synthétiques étiquetés (entraînement et test séparés), d'entraîner les modèles de manière asynchrone (`CompletableFuture`) sans bloquer l'interface JavaFX, de calculer la matrice de confusion (`TP`, `FP`, `TN`, `FN`), l'**Accuracy**, la **Precision**, le **Recall**, le **F1-Score**, et de sauvegarder/recharger les modèles (`cybershield-models.ser`).


---

## 12. Phase 4 : Expérience SOC Professionnelle

### 12.1 Refonte de l'interface et navigation
L'interface JavaFX (`MainApp`) adopte une ergonomie SOC inspirée de *Microsoft Sentinel* et *CrowdStrike* :
- **Barre latérale rétractable** (*Collapsible Sidebar*), **mode plein écran (`F11`)**, transitions douces (`FadeTransition`), et bascule dynamique entre les thèmes **Sombre** (`cybershield-dark.css`) et **Clair** (`cybershield-light.css`).
- **Centre de Notifications (`NotificationService` & `NotificationCenterController`)** : badge en temps réel dans l'en-tête, historique lu/non-lu, prévention des doublons par fenêtre de refroidissement (*cooldown*), et alertes sonores configurables par sévérité.

### 12.2 Cartographie réseau, carte mondiale et investigation
- **Topologie Réseau Interactive (`NetworkTopologyController`)** : zoom molette, déplacement (*pan*), glisser-déposer des nœuds (layout manuel ou automatique), flux animés et isolation/blocage par clic.
- **Carte Mondiale des Menaces (`GlobalThreatMapController` & `GeoLocationUtil`)** : arcs animés entre pays d'origine simulés et le datacenter HQ, filtrage par pays et curseur de relecture historique (données géographiques explicitement marquées comme simulées).
- **Espace d'Investigation d'Incidents (`IncidentWorkspaceController`)** : gestion du cycle de vie (`OPEN`, `INVESTIGATING`, `CONTAINED`, `RESOLVED`), priorités (`P1–P4`), notes d'analyste, événements associés et export de dossier.
- **Explorateur d'Événements (`EventExplorerController`)** : recherche multicritères par Streams, pagination (50 lignes/page), préréglages sauvegardés (`HashMap`), et export CSV/JSON.

### 12.3 Centre de rapports et Mode Présentation
- **Centre de Rapports (`ReportGeneratorService` & `ReportingCenterController`)** : génération de rapports exécutifs en **PDF** (via *Apache PDFBox 3.0.3*), **CSV** et **JSON** avec prévisualisation intégrée.
- **Mode Présentation (`PresentationModeService` & `PresentationModeController`)** : démonstration automatisée en 6 étapes pour la soutenance (trafic normal, brute-force, exfiltration, multi-vecteurs + réponse auto, stress test + Streams) avec contrôles *Start / Pause / Resume / Restart / Stop*.


---

## 13. Phase 5 : Sécurité, Fiabilité et Ingénierie de Performance

### 13.1 Sécurité applicative et tolérance aux pannes
- **Validation des entrées (`InputValidator`)** : validation stricte IPv4 par expression régulière, assainissement des chaînes, et vérification des chemins de fichiers pour bloquer toute traversée de répertoire (*path traversal*).
- **SQLite optimisé (`DatabaseManager` & `EventRepository`)** : index sur `(timestamp)` et `(source_ip)`, requêtes préparées systématiques, politique de réessai (*retry* x3), sauvegarde/restauration (`backupDatabase`, `restoreDatabase`) et rétention configurable (`purgeEventsOlderThanHours`, `enforceMaxEventRows`).
- **Résilience des threads (`ErrorTracker`)** : capture des exceptions inattendues dans les boucles de consommation sans interrompre le pool, et suivi de l'historique des erreurs.

### 13.2 Diagnostics système, Laboratoire de Stress et Comparaison de Maps
- **Diagnostics (`ThreadMonitorService.captureSystemHealth`)** : détection de *deadlocks* en direct via `ThreadMXBean.findDeadlockedThreads()`, métriques GC (`GarbageCollectorMXBean`), CPU, Heap et goulets d'étranglement.
- **Laboratoire de Stress (`StressTestService`)** : tests configurables jusqu'à **5 000 000 d'événements** (avec garde-fou mémoire), barre de progression et annulation.
- **Comparaison de Maps (`MapsBenchmarkService`)** : comparaison mesurée de `HashMap`, `ConcurrentHashMap`, `TreeMap`, `LinkedHashMap` et `ConcurrentSkipListMap`.
- **Couverture de code** : intégration de **JaCoCo (`0.8.12`)** dans `pom.xml`.

---

## 14. Refonte v1.1.0 : Thème 3D True Red & Carbon Black et Cours Java Avancée (EMSI)

### 14.1 Refonte visuelle 3D (`view` & `styles/`)
- **`CyberCore3DView`** (`SubScene` JavaFX 3D avec `PerspectiveCamera` à `z = -270`) : noyau de menace rouge tactique (`#EF4444` / `#DC2626`) encapsulé dans un cristal de défense cyan translucide (`#38BDF8`), rotation interactive à la souris (*drag-to-orbit*) et réaction en temps réel à l'état de simulation, au débit et au thème.
- **`OverviewController`** : bannière `// CYBERSHIELD` avec pluie hexadécimale bicolore (`matrixBg`, `setManaged(false)`), cartes KPI 3D inclinables à la souris (`PACKET_STREAM`, `NEURAL_RECON`, `BREACH_ALERTS`).
- **Thèmes Sombre & Clair complets** (`cybershield-dark.css` / `cybershield-light.css`) : palette rouge tactique pure + noir carbone (`#060606`–`#1A1A1A`), effets 3D biseautés compatibles JavaFX 21 CSS, et bascule rapide `Light`/`Dark` dans l'en-tête (`MainApp`).

### 14.2 Séparation des packages `streams`, `threads` et `exceptions`
- `com.cybershield.analytics.StreamAnalyticsService` → déplacé vers **`com.cybershield.streams`**.
- `com.cybershield.concurrency.*` → déplacé vers **`com.cybershield.threads`** (package `concurrency/` supprimé).
- Nouveau package **`com.cybershield.exceptions`** centralisant les exceptions métier.

### 14.3 Traçabilité des 10 supports de cours Java Avancée (EMSI Tanger)

| Support de cours | Concepts appliqués | Classes & méthodes clés |
| :--- | :--- | :--- |
| **`Exception.pdf`** | Blocs `static`, constantes/méthodes `final`, `try/catch/finally`, `throw`/`throws`, exceptions vérifiées & non vérifiées | `com.cybershield.exceptions.*`, `BoundedEventQueue`, `ErrorTracker`, `DatabaseManager.openCheckedConnection()` |
| **`JAVA- Chap1.pdf`** | Classe abstraite, encapsulation `protected`, méthode template `final` | `detection.AbstractThreatDetector` (`evaluate`, `clampRisk`, `describe`) |
| **`JAVA- Chap1_List.pdf`** | `ArrayList`/`subList`, `HashSet` (union/intersection/différence/`Iterator`), `TreeSet` trié, `HashMap`, benchmark `O(n)` vs `O(1)` | `analytics.CollectionRegistry` |
| **`JAVA- Lambda.pdf`** | `@FunctionalInterface`, lambdas expression/bloc, tri `Comparator` (`list.sort((a,b)->...)`) | `detection.ThreatDetector`, `RiskScoringEngine.createDefaultWithLambdas()`, `streams.StreamAnalyticsService` (`EventFilter`, `RiskMetric`, `filterEvents`, `sortByRiskDescending`, `computeTotalMetric`) |
| **`JAVA- Streams_part1.pdf`** | `filter`, `map`, `mapToInt`, `distinct`, `sorted`, `limit`, `collect`, `count`, `forEach`, `min`, `max`, `average`, flux à usage unique | `streams.StreamAnalyticsService` (`getDistinctSourceIps`, `paginateEvents`, `forEachSuspiciousEvent`, `getAverageRiskScore`, `getMinRiskScore`, `getMaxRiskScore`) |
| **`JAVA- Streams_part2.pdf`** | `flatMap`, `skip`, `peek`, `ifPresent`, `reduce` (numérique + objet `RiskSummary`), `findFirst`, `findAny`, `allMatch`, `anyMatch`, `noneMatch`, `groupingBy` + `averagingDouble` | `streams.StreamAnalyticsService` (`averageRiskByEventType`, `traceHighRiskPipeline`, `findHighestRiskEvent`, `findFirstCriticalEvent`, `findAnySuspiciousEvent`, `hasAnyCriticalThreat`, `allEventsWithinRiskLimit`, `hasNoSuspiciousEvents`, `buildRiskSummary`) |
| **`JAVA- Threads.pdf`** | `Runnable`, `start()`/`sleep()`/`join()`, isolation des exceptions worker, `synchronized(this)`, `synchronized(map)` sur `ConcurrentHashMap` | `threads.EventHandoffChannel` (`incrementCounter`, `toggleKeySafely`), `VirtualHostTask`, `NetworkSimulator` |
| **`JAVA- Threads - Part2.pdf`** | Pool custom (`ArrayBlockingQueue`), `ExecutorService` (`execute`, `submit`, `Future.isDone`/`get`, `invokeAll`, `invokeAny`), `wait()`/`notify()` & `notifyAll()` | `threads.CustomTaskThreadPool`, `threads.ThreadPoolManager`, `threads.EventHandoffChannel` (`publish`, `receive`, `awaitStartSignal`, `broadcastStartSignal`) |
| **`JAVA- Threads - Part3.pdf`** | États `Thread.State`, `ReentrantLock(true)` + `finally unlock()`, `lockInterruptibly()`, `Condition` (`await`/`signal`), évitement de *deadlock* via `tryLock(timeout)` | `threads.SecureLockCoordinator` (`incrementCount`, `executeInterruptibly`, `put`, `take`, `executeWithTwoLocks`), `threads.ThreadMonitorService` (`countThreadsByState`, `formatThreadLifecycleSummary`) |
| **`JAVA- Threads - Part4.pdf`** | `Semaphore` équitable + `LongAdder`, `acquire(n)`/`release(n)`, `tryAcquire` sécurisé, alternance Ping-Pong à 2 sémaphores | `threads.PerimeterGatekeeper` (`connectBlocking(int)`, `disconnect(int)`, `executeWithPermit`, `PhaseAlternator`) |

### 14.4 Tests & Intégration Continue (GitHub Actions)
- Ajout de `CourseConceptsTest` (5 tests) et `ThreadsAndStreamsCourseTest` (5 tests) → **40/40 tests JUnit 5 réussis** (`JaCoCo` : 128 classes analysées).
- Correction des déclarations dupliquées dans `StreamAnalyticsService.java` et fusion de la PR #1 dans `main` (`4b40cc2`) avec CI verte sur **`ubuntu-latest`** et **`windows-latest`**.
