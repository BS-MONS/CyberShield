# Contributing to CyberShield

1. Fork or branch from `main` (do not push directly without review).
2. Ensure all code targets **Java 21** and follows existing package boundaries (`model`, `config`, `exceptions`, `simulation`, `threads`, `streams`, `detection`, `ai`, `engine`, `analytics`, `repository`, `service`, `controller`, `view`, `util`).
3. Keep all network traffic and containment strictly local and synthetic.
4. Run `mvn clean test` and verify all JUnit 5 tests and JaCoCo checks pass before submitting changes.
