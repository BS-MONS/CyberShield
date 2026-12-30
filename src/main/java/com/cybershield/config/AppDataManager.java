package com.cybershield.config;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Properties;
import java.util.logging.FileHandler;
import java.util.logging.Logger;
import java.util.logging.SimpleFormatter;

public class AppDataManager {

    private static final Logger LOG = Logger.getLogger("CyberShield");
    private final Path dataDir;
    private final Path configFile;
    private final Path logsDir;
    private final Path crashDir;

    public AppDataManager() {
        this(resolveDefaultDataDir());
    }

    public AppDataManager(Path customDataDir) {
        this.dataDir = customDataDir.toAbsolutePath().normalize();
        this.configFile = dataDir.resolve("config.properties");
        this.logsDir = dataDir.resolve("logs");
        this.crashDir = dataDir.resolve("crash-reports");
        ensureDirectories();
        configureRotatingLogger();
    }

    private static Path resolveDefaultDataDir() {
        if ("true".equalsIgnoreCase(System.getProperty("cybershield.portable"))) {
            return Path.of("cybershield-data");
        }
        String localAppData = System.getenv("LOCALAPPDATA");
        if (localAppData != null && !localAppData.isBlank()) {
            return Path.of(localAppData, "CyberShield");
        }
        return Path.of(System.getProperty("user.home"), ".cybershield");
    }

    private void ensureDirectories() {
        try {
            Files.createDirectories(dataDir);
            Files.createDirectories(logsDir);
            Files.createDirectories(crashDir);
        } catch (IOException e) {
            System.err.println("[AppDataManager] Directory creation error: " + e.getMessage());
        }
    }

    private void configureRotatingLogger() {
        try {
            if (LOG.getHandlers().length == 0) {
                FileHandler fh = new FileHandler(logsDir.resolve("cybershield.log").toString(), 1_048_576, 3, true);
                fh.setFormatter(new SimpleFormatter());
                LOG.addHandler(fh);
                LOG.setUseParentHandlers(false);
            }
        } catch (IOException ignored) {
            
        }
    }

    public boolean isFirstLaunch() {
        return !Files.exists(configFile);
    }

    public Properties loadPropertiesSafely() {
        Properties props = new Properties();
        if (!Files.exists(configFile)) {
            return props;
        }
        try (InputStream in = Files.newInputStream(configFile)) {
            props.load(in);
        } catch (Exception e) {
            LOG.warning("Corrupted config.properties detected; restoring defaults: " + e.getMessage());
            try {
                Files.copy(configFile, dataDir.resolve("config.properties.corrupted"), StandardCopyOption.REPLACE_EXISTING);
            } catch (IOException ignored) {
            }
            return new Properties();
        }
        return props;
    }

    public void saveConfig(SecurityConfig config, String languageCode) {
        Properties props = new Properties();
        props.setProperty("language", languageCode != null ? languageCode : "en");
        props.setProperty("darkTheme", String.valueOf(config.isDarkTheme()));
        props.setProperty("virtualHostCount", String.valueOf(config.getVirtualHostCount()));
        props.setProperty("simulationSpeedMs", String.valueOf(config.getSimulationSpeedMs()));
        props.setProperty("workerPoolSize", String.valueOf(config.getWorkerPoolSize()));
        props.setProperty("autoBlockRiskThreshold", String.valueOf(config.getAutoBlockRiskThreshold()));
        props.setProperty("notificationsEnabled", String.valueOf(config.isNotificationsEnabled()));

        try (OutputStream out = Files.newOutputStream(configFile)) {
            props.store(out, "CyberShield v1.0.0 Configuration");
        } catch (IOException e) {
            LOG.warning("Failed to save configuration: " + e.getMessage());
        }
    }

    public void applyPropertiesToConfig(Properties props, SecurityConfig config) {
        try {
            if (props.containsKey("darkTheme")) config.setDarkTheme(Boolean.parseBoolean(props.getProperty("darkTheme")));
            if (props.containsKey("virtualHostCount")) config.setVirtualHostCount(Integer.parseInt(props.getProperty("virtualHostCount")));
            if (props.containsKey("simulationSpeedMs")) config.setSimulationSpeedMs(Integer.parseInt(props.getProperty("simulationSpeedMs")));
            if (props.containsKey("workerPoolSize")) config.setWorkerPoolSize(Integer.parseInt(props.getProperty("workerPoolSize")));
            if (props.containsKey("autoBlockRiskThreshold")) config.setAutoBlockRiskThreshold(Integer.parseInt(props.getProperty("autoBlockRiskThreshold")));
            if (props.containsKey("notificationsEnabled")) config.setNotificationsEnabled(Boolean.parseBoolean(props.getProperty("notificationsEnabled")));
        } catch (NumberFormatException e) {
            LOG.warning("Invalid numeric value in config.properties; using defaults.");
        }
    }

    public void backupConfig(Path target) throws IOException {
        if (Files.exists(configFile)) {
            Files.copy(configFile, target, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    public void restoreConfig(Path source) throws IOException {
        if (!Files.exists(source)) {
            throw new IOException("Config backup not found: " + source);
        }
        Files.copy(source, configFile, StandardCopyOption.REPLACE_EXISTING);
    }

    public void factoryReset(SecurityConfig config) {
        config.resetDefaults();
        try {
            Files.deleteIfExists(configFile);
        } catch (IOException ignored) {
        }
    }

    public Path getDataDir() { return dataDir; }
    public Path getDatabasePath() { return dataDir.resolve("cybershield.db"); }
    public Path getCrashDir() { return crashDir; }
    public Path getLogsDir() { return logsDir; }
    public static Logger getLogger() { return LOG; }
}
