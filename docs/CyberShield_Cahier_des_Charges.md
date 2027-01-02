# Cahier des Charges Complet & Dossier de Réalisation — CyberShield v1.1.0

**Système de Détection de Cybermenaces en Temps Réel en Java 21 & JavaFX 3D**

---

## 1. Fiche d'identification du projet

| Élément | Détail |
| :--- | :--- |
| **Nom du projet** | **CyberShield** (`v1.1.0`) |
| **Nature du projet** | Application desktop de surveillance réseau et détection d'intrusions (SOC simulé) |
| **Cadre académique** | Projet d'école d'ingénieurs — **EMSI (4IIR — 2ème année cycle d'ingénieur)** — Haythame Amattouch *(Encadrant : `[À compléter]`)* |
| **Langage & Runtime** | **Java 21** (105 fichiers `.java` principaux + 9 classes de tests) |
| **Interface graphique** | **JavaFX 21.0.4** (scène 3D `CyberCore3DView` + thèmes **True Red & Carbon Black** Sombre/Clair) + **AtlantaFX 2.0.1** + Mode Terminal ANSI (`ConsoleApp`) |
| **Base de données** | **SQLite** (`sqlite-jdbc 3.46.1.0`) |
| **Rapports & Exports** | **Apache PDFBox 3.0.3** (PDF), CSV, JSON |
| **Tests & Couverture** | **JUnit 5 (5.10.3)** — **40 tests automatisés** — + **JaCoCo 0.8.12** (128 classes analysées) |
| **Build & CI/CD** | **Apache Maven 3.9.9** (`pom.xml`) + GitHub Actions (`.github/workflows/ci.yml`) |
| **Dépôt GitHub** | [https://github.com/BS-MONS/CyberShield](https://github.com/BS-MONS/CyberShield) |

---

## 2. Contexte, problématique et objectifs

### 2.1 Contexte
Dans un centre opérationnel de sécurité (**SOC**), les analystes doivent absorber un flux continu d'événements réseau hétérogènes (connexions HTTP, requêtes DNS, tentatives SSH, transferts de fichiers), détecter les comportements anormaux en quelques millisecondes et déclencher des mesures de confinement avant toute compromission.

### 2.2 Problématique
Comment concevoir, en **Java pur** et sans dépendance à des API externes payantes, une application desktop complète qui :
1. Simule de manière réaliste plusieurs machines générant du trafic normal et malveillant en parallèle ;
2. Traite des dizaines de milliers d'événements sans perte de données, sans *race condition* et sans *deadlock* ;
3. Démontre de façon architecturale et mesurable la maîtrise des **Streams API**, des **Maps/Collections** et du **Multithreading** ;
4. Offre une interface graphique moderne, fluide et exploitable en démonstration devant un jury.

### 2.3 Périmètre strict et sécurité
- **Environnement 100 % synthétique et local** : Aucun paquet réel n'est envoyé sur un réseau externe, aucun scan n'est effectué hors simulation et le pare-feu du système d'exploitation hôte n'est jamais modifié.
- **Données persistantes isolées** : Les fichiers utilisateur, configurations et la base SQLite sont stockés dans `%LOCALAPPDATA%\CyberShield`.

---

## 3. Comment nous avons réalisé l'ensemble du projet (Démarche en 8 phases)

Le projet a été construit selon une démarche incrémentale rigoureuse en 8 phases, chaque phase étant validée par compilation Maven et tests JUnit 5 avant de passer à la suivante :

### Phase 1 — Socle architectural, Simulation, Moteur concurrent & SQLite
1. **Initialisation Maven (`pom.xml`)** : Configuration Java 21, JavaFX 21, SQLite JDBC, PDFBox, JUnit 5, JaCoCo et `maven-shade-plugin`.
2. **Modèles métier (`model`)** : Création de `NetworkEvent`, `SecurityAlert`, `BlockedIpEntry`, `EventType`, `ThreatSeverity`, `DashboardSnapshot`.
3. **Simulateur multi-threads (`simulation`, `threads`)** : Implémentation de `NetworkSimulator` lançant un pool de tâches `VirtualHostTask` (`Runnable`) régulées par `PerimeterGatekeeper` (`Semaphore`) et mises en pause/reprise par `synchronized` / `wait()` / `notifyAll()`.
4. **Moteur Producteur-Consommateur (`engine`)** : Mise en place de `BoundedEventQueue` (`ArrayBlockingQueue` bornée à `15 000` événements) et d'`EventProcessingEngine` avec travailleurs consommateurs (`ExecutorService`).
5. **Persistance SQLite (`repository`)** : Création des tables et dépôts `DatabaseManager`, `EventRepository`, `AlertRepository`, `BlockedIpRepository` utilisant des `PreparedStatement`.

### Phase 2 — Détection avancée, Scénarios, Topologie & Laboratoire de performance
1. **Moteur de règles (`detection`)** : Développement de `FailedAuthDetector`, `AbnormalTrafficDetector`, `UnusualAccessDetector`, `CorrelationDetector` et `RiskScoringEngine` (score `0–100`).
2. **Fenêtres temporelles & expiration** : Suivi par IP dans `IpActivityState` et expiration automatique des IP bloquées via `ScheduledExecutorService`.
3. **Scénarios de simulation (`SimulationScenario`)** : Normal, Force brute SSH, Trafic anormal, Accès suspect, Menaces multi-vecteurs, Test de charge.
4. **Laboratoire de performance (`analytics`)** : Développement de `PerformanceLabService` comparant boucles `for`, `stream()`, `parallelStream()`, `ExecutorService` et `CompletableFuture` sur `1 000` à `1 000 000` événements synthétiques.

### Phase 3 — Intelligence Artificielle locale & Corrélation d'incidents (`ai`)
1. **Détection hybride (`HybridDetectionEngine`)** : Fusion du score des règles, de la détection statistique (`StatisticalAnomalyDetector`) et des modèles ML locaux (`LogisticRegressionModel`, `NaiveBayesModel`).
2. **Profilage comportemental (`DeviceBehavioralProfile`)** : Apprentissage du trafic normal par IP stocké dans `ConcurrentHashMap`.
3. **Corrélation & Réponse (`IncidentCorrelationEngine`, `AutomatedResponseEngine`)** : Regroupement des alertes en `SecurityIncident` et isolation automatique simulée.
4. **Assistant analytique (`SecurityAssistantService`)** : Répond aux questions de l'utilisateur exclusivement à partir des statistiques réelles du moteur.
5. **Laboratoire ML (`MachineLearningLabService`, `MlLabController`)** : Entraînement asynchrone (sans bloquer JavaFX), calcul d'Accuracy, Precision, Recall, F1-score et matrice de confusion.

### Phase 4 — Expérience SOC professionnelle & Mode Démonstration
1. **Nouveaux espaces d'investigation** : `IncidentWorkspaceController`, `EventExplorerController` (pagination, filtres combinés), `GlobalThreatMapController`, `NotificationCenterController`, `ReportingCenterController` (export PDF/CSV/JSON via `ReportGeneratorService`).
2. **Mode Présentation (`PresentationModeService`, `PresentationModeController`)** : Démonstration guidée automatique (démarrer, mettre en pause, reprendre, redémarrer).

### Phase 5 — Fiabilité, Audit de concurrence & Tests de charge
1. **Tests de stress & Maps (`StressTestService`, `MapsBenchmarkService`)** : Mesure comparative de `HashMap`, `ConcurrentHashMap`, `TreeMap`, `LinkedHashMap` et `ConcurrentSkipListMap`.
2. **Tolérance aux pannes (`ErrorTracker`, `CrashRecoveryManager`, `InputValidator`)** : Récupération sur exception des workers, validation stricte des entrées et gestionnaire global d'exceptions non gérées.
3. **Diagnostics système (`SystemHealthController`, `ThreadMonitorService`)** : Surveillance temps réel JVM (Heap, CPU, GC, états des threads via `ThreadMXBean`).

### Phase 6 — Documentation académique & Livrables EMSI (`docs/`)
- Rédaction du rapport Word/PDF, de la présentation PowerPoint (18 slides), des fiches de soutenance et questions de jury, et génération de 10 diagrammes UML (`.mmd` et `.png`).

### Phase 7 — Packaging, Simplification pédagogique & Refonte UI/UX
1. **Packaging autonome (`CyberShield-v1.0.0/`)** : Image portable `jpackage` avec runtime Java inclus et scripts d'installation.
2. **Simplification du code** : Refactorisation de `VirtualHostTask`, `EventProcessingEngine`, `StreamAnalyticsService`, `RiskScoringEngine`, `ThreadPoolManager` et `CyberShieldService` en méthodes courtes et lisibles (style cours Java avancée), suppression des commentaires superflus et nettoyage des fichiers temporaires.
3. **Résolution de bugs critiques rencontrés et corrigés** :
   - *Écran blanc au démarrage* : `GlobalThreatMapController.drawMap()` appelait `cachedEvents.subList(0, 1)` sur une liste vide à chaque frame (`60 fps`), bloquant le rendu JavaFX. Corrigé par bornage `Math.min(cachedEvents.size(), ...)`.
   - *Chevauchement des labels du PieChart* : `OverviewController` remplaçait toutes les données du `PieChart` toutes les `650 ms`. Corrigé par légende inférieure + cache de signature.
   - *Support 3D / D3D* : Suppression de `prism.order=sw` dans `Launcher.java` pour conserver le pipeline matériel `D3DPipeline`.
4. **Refonte UI/UX & Publication GitHub** : Intégration d'AtlantaFX, création d'icônes SVG (`UiIcons`), puis publication sur GitHub (`https://github.com/BS-MONS/CyberShield`).

### Phase 8 — Refonte 3D True Red & Carbon Black et Alignement Complet sur les 10 Cours Java EMSI (`v1.1.0`)
1. **Design 3D True Red & Carbon Black** : Création de `CyberCore3DView` (JavaFX 3D `SubScene` drag-to-orbit), cartes KPI 3D inclinables à la souris, pluie hexadécimale bicolore rouge/cyan, parité Sombre/Clair (`cybershield-dark.css` / `cybershield-light.css`) et bascule rapide `Light`/`Dark` dans l'en-tête.
2. **Séparation explicite des packages** : Déplacement de `StreamAnalyticsService` vers `com.cybershield.streams`, déplacement de `concurrency/*` vers `com.cybershield.threads` et création de `com.cybershield.exceptions`.
3. **Intégration des 10 PDF de cours EMSI** :
   - *Exceptions / OOP / Collections / Lambdas* : `CyberShieldException`, `DatabaseAccessException`, `InvalidQueueCapacityException`, `ThreatValidationException`, `AbstractThreatDetector`, `CollectionRegistry`, `@FunctionalInterface` et tri `Comparator`.
   - *Streams Parts 1 & 2* : `distinct`, `skip`, `limit`, `peek`, `forEach`, `min`/`max`/`average`, `ifPresent`, `reduce` (`RiskSummary`), `findFirst`/`findAny`, `anyMatch`/`allMatch`/`noneMatch`, `groupingBy` + `averagingDouble`.
   - *Threads Parts 1 à 4* : `CustomTaskThreadPool`, `EventHandoffChannel` (`synchronized`, `wait`/`notify`/`notifyAll`, `ConcurrentHashMap`), `SecureLockCoordinator` (`ReentrantLock(true)`, `lockInterruptibly`, double `Condition`, `tryLock`), `ThreadPoolManager` (`executeWorker`, `submitRunnableFuture`, `invokeAnyCallable`), `PerimeterGatekeeper` (permis multiples, `executeWithPermit`, `PhaseAlternator`) et `ThreadMonitorService` (états `Thread.State`).
4. **Validation CI & Profil GitHub** : Correction de déclarations dupliquées dans `StreamAnalyticsService`, ajout de `CourseConceptsTest` et `ThreadsAndStreamsCourseTest` (**40/40 tests**), fusion de la PR #1 dans `main` (`4b40cc2`) avec CI verte (Ubuntu & Windows), et mise à jour du profil GitHub (`BS-MONS/BS-MONS`).

---

## 4. Spécifications fonctionnelles détaillées

### F1. Simulation réseau (`NetworkSimulator`, `VirtualHostTask`)
- Chaque hôte virtuel (`WKSTN-01`, `WKSTN-02`, ...) génère en continu des événements normaux (`generateNormalEvent`) et suspects (`generateSuspiciousEvent`) selon le scénario actif.
- L'utilisateur règle le nombre de machines virtuelles, la vitesse de simulation (`ms`), le ratio de trafic suspect et le scénario.

### F2. Traitement concurrent (`EventProcessingEngine`)
- **Flux par événement (`processSingleEvent`)** :
  1. `updateActivityMaps(event)` : met à jour `ipActivityMap` (`computeIfAbsent`), `eventCountByIp` (`merge`) et `eventTypeCounts` (`compute`).
  2. `hybridEngine.evaluate(...)` : combine règles + statistique + ML pour produire le score `0–100`.
  3. `recordInHistoryTreeMap(event)` : insère l'événement dans `chronologicalHistory` (`TreeMap`) sous `ReentrantLock` tout en bornant le tampon mémoire à `25 000` événements.
  4. `handleThreatAlert(...)` : crée `SecurityAlert`, déclenche `AutomatedResponseEngine`, corrèle l'incident, publie la notification et sauvegarde en SQLite via `CompletableFuture` (`runAsyncIo`).

### F3. Analytique par Streams (`StreamAnalyticsService`)
- `groupEventsByType` : `Collectors.groupingBy(NetworkEvent::getEventType, Collectors.counting())`
- `partitionSuspiciousEvents` : `Collectors.partitioningBy(NetworkEvent::isSuspicious)`
- `calculateSuspiciousBytesTransferred` : `filter` -> `map` -> `reduce(0L, Long::sum)`
- `topPayloadTags` : `flatMap` -> `groupingBy` -> `sortTopEntries` (`LinkedHashMap`)
- `rankTopSuspiciousIps` : `filter` -> `Collectors.toMap(..., Double::sum)` -> `sorted` -> `LinkedHashMap`
- `runStreamBenchmark` : compare `stream()` et `parallelStream()` avec phase de chauffe (*warm-up*) et mesure en nanosecondes.

### F4. Persistance SQLite (`DatabaseManager`, `*Repository`)
- **Tables** :
  - `network_events` : `id`, `timestamp`, `source_ip`, `destination_ip`, `source_host`, `port`, `event_type`, `bytes_transferred`, `risk_score`, `suspicious`, `details`.
  - `security_alerts` : `id`, `timestamp`, `source_ip`, `threat_type`, `severity`, `risk_score`, `description`, `related_events`, `blocked`.
  - `blocked_ips` : `ip_address`, `reason`, `blocked_at`, `expires_at`, `risk_score`, `auto_blocked`.

### F5. Interfaces utilisateur (`MainApp`, `CyberCore3DView`, `ConsoleApp`)
- **Interface JavaFX 3D (Thème True Red & Carbon Black)** :
  - Palette rouge tactique pure (`#EF4444` / `#DC2626` / `#B91C1C`) sur noir carbone (`#060606`–`#1A1A1A`), accent cyan (`#38BDF8`) pour le bouclier et ambre (`#F59E0B`) pour les avertissements, avec **parité Sombre/Clair complète** (`cybershield-dark.css` / `cybershield-light.css`) et bouton rapide `Light`/`Dark` dans l'en-tête.
  - Barre supérieure avec onglets icônes : **Overview**, **Live Events**, **Network**, **Threats**, **Threads**, **Reports**, **Settings**.
  - **Overview** : bannière `// CYBERSHIELD` avec pluie hexadécimale bicolore (`matrixBg`), scène interactive JavaFX 3D **`CyberCore3DView`** (drag-to-orbit), 3 cartes KPI 3D inclinables à la souris (`PACKET_STREAM`, `NEURAL_RECON`, `BREACH_ALERTS`), courbe temps réel, badges pilules, contrôle moteur, grille d'hôtes, flux d'alertes, *Security Feed* et *Ask Assistant*.
  - **Live Events** : tableau temps réel avec recherche, filtres, formatage monospace (`KB`/`MB`) et panneau *Event Details* avec bouton `Block Source IP`.
  - **Threats** : espace d'investigation avec onglets par statut, tableau compact `38 px`, barres de risque et inspecteur latéral *Threat Inspector*.
  - **Network** : topologie interactive avec zoom, pan, filtrage par rôle d'appareil et inspecteur.
- **Interface Terminal (`ConsoleApp`)** : tableau de bord ANSI autonome utilisable uniquement en console.

---

## 5. Architecture logicielle & Les 3 piliers Java

### 5.1 Arborescence des packages (`src/main/java/com/cybershield`)

| Package | Responsabilité |
| :--- | :--- |
| `model` | Modèles de données (`NetworkEvent`, `SecurityAlert`, `BlockedIpEntry`, `DashboardSnapshot`, etc.) |
| `simulation` | Producteurs réseau multi-hôtes (`NetworkSimulator`, `VirtualHostTask`) |
| `threads` | Pools, file bornée, sémaphore, verrous, moniteurs et monitoring (`ThreadPoolManager`, `CustomTaskThreadPool`, `BoundedEventQueue`, `PerimeterGatekeeper`, `EventHandoffChannel`, `SecureLockCoordinator`, `ThreadMonitorService`, `ErrorTracker`) |
| `streams` | Analytique complète Java Streams Parts 1 & 2, lambdas & interfaces fonctionnelles (`StreamAnalyticsService`) |
| `exceptions` | Exceptions personnalisées métier (`CyberShieldException`, `DatabaseAccessException`, `InvalidQueueCapacityException`, `ThreatValidationException`) |
| `engine` | Moteur consommateur central (`EventProcessingEngine`) |
| `detection` | Détecteurs de menaces et moteur de scoring (`AbstractThreatDetector`, `RiskScoringEngine`, `HybridDetectionEngine`, `IpActivityState`) |
| `ai` | Modèles ML, profils, corrélation et assistant (`MachineLearningLabService`, `DeviceBehavioralProfile`, `IncidentCorrelationEngine`, `SecurityAssistantService`) |
| `analytics` | Registre de collections et benchmarks (`CollectionRegistry`, `PerformanceLabService`, `StressTestService`, `MapsBenchmarkService`) |
| `repository` | Accès SQLite sécurisé par `PreparedStatement` |
| `service` | Façade applicative (`CyberShieldService`, `NotificationService`, `PresentationModeService`) |
| `controller` | Contrôleurs des vues JavaFX et console |
| `view` | Lanceurs et composants UI (`Launcher`, `MainApp`, `ConsoleApp`, `OnboardingWizard`, `UiIcons`) |
| `config` & `util` | Configuration (`SecurityConfig`, `AppDataManager`) et utilitaires (`ReportGeneratorService`, `CsvExporter`, `CrashRecoveryManager`, `InputValidator`) |

### 5.2 Synthèse technique des 3 concepts obligatoires

1. **Multithreading** :
   - Producteurs (`VirtualHostTask` via `ExecutorService`) -> `BoundedEventQueue` (`ArrayBlockingQueue`) -> Consommateurs (`EventProcessingEngine` via `ThreadPoolManager`).
   - Tâches périodiques (`ScheduledExecutorService`) pour le calcul de débit (`events/s`) et l'expiration des blocages.
   - Sauvegardes SQLite et entraînement ML asynchrones (`CompletableFuture`).
   - Mises à jour UI exclusivement sur le thread JavaFX via `Platform.runLater(...)`.
2. **Maps & Collections** :
   - `ConcurrentHashMap` (`ipActivityMap`, `deviceProfiles`, `eventCountByIp`, `eventTypeCounts`, `blockedIps`) pour la concurrence sans verrou global.
   - `TreeMap` sous `ReentrantLock` pour l'historique chronologique trié par `Instant`.
   - `HashMap` sous `ReentrantReadWriteLock` dans `SecurityConfig`.
   - `LinkedHashMap` pour préserver l'ordre des classements Streams.
3. **Streams API** :
   - Pipelines complets (`filter`, `map`, `flatMap`, `reduce`, `sorted`, `groupingBy`, `partitioningBy`, `toMap`, `parallelStream`) dans `StreamAnalyticsService` et dans les contrôleurs de filtrage (`LiveMonitorController`, `ThreatManagementController`, `EventExplorerController`).

---

## 6. Spécifications non fonctionnelles & Tests

### 6.1 Exigences non fonctionnelles
- **Réactivité UI** : Aucune opération I/O ou ML sur le thread JavaFX.
- **Arrêt gracieux** : `ThreadPoolManager.shutdown()` appelle `shutdown()` puis `awaitTermination()` sur les 4 pools avant `shutdownNow()`.
- **Sécurité** : Requêtes SQL paramétrées, validation des chemins/entrées (`InputValidator`), zéro exposition de secrets.

### 6.2 Suite de tests automatisés (40 tests JUnit 5 — 100 % réussis)

| Classe de test | Nb tests | Périmètre vérifié |
| :--- | :---: | :--- |
| `Phase3AiTest` | 5 | Entraînement ML, métriques F1, profils, corrélation, assistant |
| `StreamAnalyticsTest` | 3 | `groupingBy`, `partitioningBy`, `flatMap`, `reduce`, benchmark seq vs par |
| `ThreatDetectionTest` | 4 | Force brute, trafic anormal, scan de ports, score `0–100` |
| `ConcurrencyAndEngineTest` | 4 | Producteur-Consommateur, `ConcurrentHashMap`, absence de deadlock |
| `Phase2IntegrationTest` | 5 | Scénarios, expiration de blocage, persistance SQLite |
| `Phase4SocTest` | 4 | Topologie, notifications, exports CSV/JSON/PDF |
| `Phase5ReliabilityTest` | 5 | Récupération d'erreurs, validation d'entrées, tests de charge |
| `CourseConceptsTest` | 5 | Exceptions, `AbstractThreatDetector`, `CollectionRegistry`, lambdas & `Comparator` |
| `ThreadsAndStreamsCourseTest` | 5 | Streams Parts 1–2, `CustomTaskThreadPool`, `EventHandoffChannel`, `SecureLockCoordinator`, `PhaseAlternator`, états `Thread.State` |

---

## 7. Livrables du projet

- **Code source & CI** : `src/`, `pom.xml`, `.github/workflows/ci.yml` ([GitHub BS-MONS/CyberShield](https://github.com/BS-MONS/CyberShield))
- **Cahier des charges** : `docs/CyberShield_Cahier_des_Charges.md`, `.docx`, `.pdf`
- **Rapport & Soutenance** : `docs/CyberShield_Rapport.docx` & `.pdf`, `docs/CyberShield_Presentation.pptx`, `docs/CyberShield_Soutenance.pdf`, `docs/CyberShield_Questions_Jury.pdf`, `docs/CyberShield_Documentation_Technique.pdf`, `docs/CyberShield_Guide_Utilisateur.pdf`
- **Diagrammes & Mesures** : `docs/uml/` (10 diagrammes `.mmd` + `.png`) et `docs/charts/`

---

## 8. Explication détaillée du code et des mécanismes clés

### 8.1 Producteur multi-threads (`VirtualHostTask.java`)
Chaque hôte virtuel exécute la méthode `run()` dans son propre thread géré par `NetworkSimulator` :
- **Pause/Reprise sans consommation CPU (`synchronized` + `wait`)** :
  ```java
  synchronized (pauseMonitor) {
      while (pausedCheck.getAsBoolean() && runningCheck.getAsBoolean()) {
          pauseMonitor.wait(250);
      }
  }
  ```
  Lorsque l'utilisateur clique sur *Pause*, les threads producteurs dorment sur `pauseMonitor.wait(250)` ; au clic sur *Resume*, `NetworkSimulator` appelle `pauseMonitor.notifyAll()` pour les réveiller proprement.
- **Contrôle d'admission par Sémaphore (`PerimeterGatekeeper`)** :
  Avant de placer un paquet dans la file, le producteur acquiert un permis via `gatekeeper.tryConnect()` et le libère systématiquement dans un bloc `finally { gatekeeper.disconnect(); }`.

### 8.2 Pipeline Consommateur & Maps concurrentes (`EventProcessingEngine.java`)
Les threads consommateurs lisent la file bornée (`eventQueue.poll(100, TimeUnit.MILLISECONDS)`) et exécutent `processSingleEvent(event)` en 4 étapes :
1. **`updateActivityMaps(NetworkEvent event)`** — Opérations atomiques sur `ConcurrentHashMap` :
   ```java
   IpActivityState ipState = ipActivityMap.computeIfAbsent(event.getSourceIp(), IpActivityState::new);
   ipState.recordEvent(event, config.getTimeWindowSeconds());
   eventCountByIp.merge(event.getSourceIp(), 1L, Long::sum);
   eventTypeCounts.compute(event.getEventType(), (k, v) -> (v == null) ? 1 : v + 1);
   ```
   - `computeIfAbsent` évite la création concurrente de deux objets `IpActivityState` pour une même IP.
   - `merge` incrémente atomiquement le compteur d'événements par IP.
   - `compute` met à jour atomiquement la répartition par `EventType`.
2. **Évaluation Hybride (`HybridDetectionEngine`)** :
   Combine le score déterministe (`RiskScoringEngine`), le Z-score statistique (`StatisticalAnomalyDetector`) et les probabilités d'anomalie de `LogisticRegressionModel` et `NaiveBayesModel` en un score unifié `0–100`.
3. **Historique chronologique (`recordInHistoryTreeMap`)** :
   Protégé par `ReentrantLock(true)` (verrou équitable), il insère l'événement dans `TreeMap<Instant, List<NetworkEvent>>` et purge les plus anciens au-delà de `25 000` entrées pour garantir une empreinte RAM bornée.
4. **Réponse & Persistance asynchrone (`handleThreatAlert`)** :
   Crée `SecurityAlert`, déclenche `AutomatedResponseEngine`, corrèle l'alerte dans `IncidentCorrelationEngine`, notifie l'interface via `NotificationService`, signale `newAlertCondition.signalAll()` et enregistre en SQLite via `threadPoolManager.runAsyncIo(...)` (`CompletableFuture`).

### 8.3 Traitement analytique par Streams (`StreamAnalyticsService.java`)
- **`calculateSuspiciousBytesTransferred`** : Chaîne `filter(NetworkEvent::isSuspicious)` -> `map(NetworkEvent::getBytesTransferred)` -> `reduce(0L, Long::sum)`.
- **`topPayloadTags`** : Aplatit les listes de tags via `flatMap(e -> e.getPayloadTags().stream())`, compte avec `groupingBy`, puis trie dans un `LinkedHashMap` via `sortTopEntries(...)`.
- **`rankTopSuspiciousIps`** : Agrège les scores par IP via `Collectors.toMap(..., Double::sum)` puis extrait les `limit` IP les plus critiques en ordre décroissant.
- **`runStreamBenchmark`** : Effectue une passe de chauffe (*warm-up*) puis mesure en nanosecondes le temps séquentiel (`stream()`) face au temps parallèle (`parallelStream()`) avec calcul du facteur d'accélération (*speedup*).

### 8.4 Gestion des pools et arrêt gracieux (`ThreadPoolManager.java`)
- Maintient 4 pools distincts :
  1. `workerPool` (redimensionnable dynamiquement via `resizeWorkerPool(newSize)`) pour les consommateurs ;
  2. `asyncIoPool` (`2` threads daemon) pour les écritures SQLite (`CompletableFuture`) ;
  3. `callablePool` (`2` threads daemon) pour les tâches `Callable<T>` ;
  4. `scheduler` (`ScheduledExecutorService`) pour le calcul de débit (`1 000 ms`) et l'expiration des blocages (`5 000 ms`).
- À la fermeture de l'application (`MainApp.stop()`), `shutdown()` appelle `pool.shutdown()` puis `pool.awaitTermination(...)` avant `pool.shutdownNow()`.

---

## 9. Dictionnaire détaillé des modules et parcours écrans

### 9.1 Modules d'Intelligence Artificielle et Analytique
- **`LogisticRegressionModel` & `NaiveBayesModel`** : Classifieurs binaires entraînés localement sur vecteurs extraits par `FeatureExtractor` (port, octets, type d'événement, fréquence IP).
- **`DeviceBehavioralProfile`** : Conserve la moyenne mobile du volume réseau, les ports habituels et les écarts comportementaux pour chaque IP observée.
- **`PerformanceLabService` / `StressTestService` / `MapsBenchmarkService`** : Exécutent des campagnes reproductibles (jusqu'à `1 000 000+` événements synthétiques selon la RAM) en mesurant temps d'exécution, débit (`ev/s`), latence et mémoire heap utilisée.
- **`ReportGeneratorService`** : Génère des rapports complets au format **PDF** (via Apache PDFBox), **CSV** (`CsvExporter`) et **JSON**.

### 9.2 Parcours détaillé des écrans JavaFX
1. **Overview (3 colonnes)** :
   - *Gauche* : Courbe de trafic temps réel, 4 badges pilules (`ev`, `thr`, `blk`, `threads`), panneau *Engine Control* (`Start`/`Pause`/`Stop`), grille `2x2` *Monitored Hosts*.
   - *Centre* : Barre de statut globale (`Inject 10k`), 3 cartes gradient (*Network Traffic*, *AI & Detection*, *Active Threats*), liste des alertes récentes avec bouton direct `Block`/`Unblock`.
   - *Droite* : *Security Feed* en direct + champ interactif *Ask Security Assistant*.
2. **Live Events** (`Live Stream` & `Event Explorer`) : Tableau contraint sans défilement horizontal, colonnes IP/Port/Taille (`KB`/`MB`) en police monospace, filtres par texte/type/suspicion et inspecteur *Event Details* avec bouton `Block Source IP`.
3. **Network** (`Topology` & `Threat Map`) : Graphe interactif des hôtes/serveurs/menaces avec zoom, déplacement (*pan*), filtrage par type et inspecteur latéral de périphérique.
4. **Threats** (`Threats`, `Incidents`, `Intelligence`) : Onglets par statut avec compteurs dynamiques, tableau `38 px` avec cases à cocher, barres de score de risque, menu d'actions contextuel `...` et inspecteur *Threat Inspector* ; suivi des incidents corrélés et scores IA.
5. **Threads** (`Thread Monitor`, `Performance Lab`, `Stress Lab`, `ML Lab`, `Diagnostics`) : États des threads (`ThreadMXBean`), comparaison Streams/Maps, tests de charge et métriques JVM.
6. **Reports & Settings** : Graphiques analytiques, génération PDF/CSV/JSON, centre de notifications, mode démonstration, préférences (thème sombre/clair, seuils de détection) et page *À propos*.

---

## 10. Guide d'installation, compilation et exécution

- **Prérequis** : JDK 21, Apache Maven 3.9+ (ou utiliser la version portable `CyberShield-v1.0.0/Portable/CyberShield/CyberShield.exe` sans prérequis).
- **Lancer les tests automatisés (40/40)** :
  ```powershell
  mvn test
  ```
- **Lancer l'interface graphique JavaFX** :
  ```powershell
  mvn compile javafx:run
  ```
- **Lancer l'édition Terminal (Pac-Man ANSI)** :
  ```powershell
  mvn exec:java
  ```
- **Construire le JAR exécutable** :
  ```powershell
  mvn clean package
  java -jar target\cybershield-1.0.0.jar
  ```

---

## 11. Traçabilité complète des 10 cours Java Avancée (EMSI Tanger)

| Support de cours | Concepts Java appliqués | Implémentation dans CyberShield |
| :--- | :--- | :--- |
| **`Exception.pdf`** | Blocs `static`, constantes/méthodes `final`, `try/catch/finally`, `throw`/`throws`, exceptions vérifiées & non vérifiées | `exceptions.CyberShieldException`, `DatabaseAccessException`, `InvalidQueueCapacityException`, `ThreatValidationException`, `threads.BoundedEventQueue`, `threads.ErrorTracker`, `repository.DatabaseManager` |
| **`JAVA- Chap1.pdf`** | Classe abstraite, encapsulation `protected`, méthode template `final`, polymorphisme | `detection.AbstractThreatDetector` (`evaluate`, `clampRisk`, `describe`) |
| **`JAVA- Chap1_List.pdf`** | `ArrayList`/`subList`, `HashSet` (union/intersection/différence/`Iterator`), `TreeSet`, `HashMap`, benchmark `O(n)` vs `O(1)` | `analytics.CollectionRegistry` |
| **`JAVA- Lambda.pdf`** | `@FunctionalInterface`, lambdas (expression & bloc), tri `Comparator` (`list.sort((a,b)->...)`) | `detection.ThreatDetector`, `RiskScoringEngine.createDefaultWithLambdas()`, `streams.StreamAnalyticsService` (`EventFilter`, `RiskMetric`, `filterEvents`, `sortByRiskDescending`, `computeTotalMetric`) |
| **`JAVA- Streams_part1.pdf`** | `filter`, `map`, `mapToInt`, `distinct`, `sorted`, `limit`, `collect`, `count`, `forEach`, `min`, `max`, `average`, flux à usage unique | `streams.StreamAnalyticsService` (`getDistinctSourceIps`, `paginateEvents`, `forEachSuspiciousEvent`, `getAverageRiskScore`, `getMinRiskScore`, `getMaxRiskScore`) |
| **`JAVA- Streams_part2.pdf`** | `flatMap`, `skip`, `peek`, `ifPresent`, `reduce` (numérique & objet `RiskSummary`), `findFirst`, `findAny`, `allMatch`, `anyMatch`, `noneMatch`, `groupingBy` + `averagingDouble` | `streams.StreamAnalyticsService` (`averageRiskByEventType`, `traceHighRiskPipeline`, `findHighestRiskEvent`, `findFirstCriticalEvent`, `findAnySuspiciousEvent`, `hasAnyCriticalThreat`, `allEventsWithinRiskLimit`, `hasNoSuspiciousEvents`, `buildRiskSummary`) |
| **`JAVA- Threads.pdf`** | `Runnable`, `start()`/`sleep()`/`join()`, isolation des exceptions, `synchronized(this)`, `synchronized(map)` sur `ConcurrentHashMap` | `threads.EventHandoffChannel` (`incrementCounter`, `toggleKeySafely`), `simulation.VirtualHostTask`, `simulation.NetworkSimulator` |
| **`JAVA- Threads - Part2.pdf`** | Pool custom (`ArrayBlockingQueue`), `ExecutorService` (`execute`, `submit`, `Future.isDone`/`get`, `invokeAll`, `invokeAny`), `wait()`/`notify()` & `notifyAll()` | `threads.CustomTaskThreadPool`, `threads.ThreadPoolManager`, `threads.EventHandoffChannel` (`publish`, `receive`, `awaitStartSignal`, `broadcastStartSignal`) |
| **`JAVA- Threads - Part3.pdf`** | États `Thread.State`, `ReentrantLock(true)` + `finally unlock()`, `lockInterruptibly()`, `Condition` (`await`/`signal`), évitement de *deadlock* (`tryLock`) | `threads.SecureLockCoordinator` (`incrementCount`, `executeInterruptibly`, `put`, `take`, `executeWithTwoLocks`), `threads.ThreadMonitorService` (`countThreadsByState`, `formatThreadLifecycleSummary`) |
| **`JAVA- Threads - Part4.pdf`** | `Semaphore` équitable + `LongAdder`, `acquire(n)`/`release(n)`, `tryAcquire` sécurisé, alternance Ping-Pong à 2 sémaphores | `threads.PerimeterGatekeeper` (`connectBlocking(int)`, `disconnect(int)`, `executeWithPermit`, `PhaseAlternator`) |

---

## 12. État GitHub & Intégration Continue (au 02/01/2027)

- **Branche `main`** : Pull Request **#1** fusionnée (`squash merge`, commit `4b40cc2`).
- **GitHub Actions CI (`.github/workflows/ci.yml`)** : Exécution verte (`SUCCESS`) sur **`ubuntu-latest`** et **`windows-latest`**.
- **Suite de tests** : **40/40 tests JUnit 5 réussis** (`CourseConceptsTest` et `ThreadsAndStreamsCourseTest` inclus) — JaCoCo : **128 classes analysées**.
- **Profil GitHub (`BS-MONS/BS-MONS`)** : Mis à jour avec les compétences `Java` / `Maven` et le projet `CyberShield` en tête des *Featured Projects*.
