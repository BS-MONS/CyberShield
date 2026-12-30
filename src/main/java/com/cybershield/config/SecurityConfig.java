package com.cybershield.config;

import com.cybershield.model.SimulationScenario;

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.locks.ReentrantReadWriteLock;

public class SecurityConfig {

    public static final String KEY_VIRTUAL_HOST_COUNT = "virtualHostCount";
    public static final String KEY_SIMULATION_SPEED_MS = "simulationSpeedMs";
    public static final String KEY_WORKER_POOL_SIZE = "workerPoolSize";
    public static final String KEY_FAILED_AUTH_THRESHOLD = "failedAuthThreshold";
    public static final String KEY_ABNORMAL_TRAFFIC_BYTES = "abnormalTrafficBytesThreshold";
    public static final String KEY_PORT_SCAN_THRESHOLD = "portScanThreshold";
    public static final String KEY_AUTO_BLOCK_RISK_THRESHOLD = "autoBlockRiskThreshold";
    public static final String KEY_NOTIFICATIONS_ENABLED = "notificationsEnabled";
    public static final String KEY_SUSPICIOUS_RATIO = "suspiciousTrafficRatio";
    public static final String KEY_SIMULATION_SCENARIO = "simulationScenario";
    public static final String KEY_TIME_WINDOW_SECONDS = "timeWindowSeconds";
    public static final String KEY_AUTO_BLOCK_EXPIRATION_SECONDS = "autoBlockExpirationSeconds";
    public static final String KEY_CORRELATION_THRESHOLD = "correlationThreshold";
    public static final String KEY_DARK_THEME = "darkTheme";

    private final HashMap<String, Object> configMap = new HashMap<>();
    private final ReentrantReadWriteLock lock = new ReentrantReadWriteLock();

    public SecurityConfig() {
        resetDefaults();
    }

    public final void resetDefaults() {
        lock.writeLock().lock();
        try {
            configMap.clear();
            configMap.put(KEY_VIRTUAL_HOST_COUNT, 6);
            configMap.put(KEY_SIMULATION_SPEED_MS, 120);
            configMap.put(KEY_WORKER_POOL_SIZE, Math.max(2, Runtime.getRuntime().availableProcessors() / 2));
            configMap.put(KEY_FAILED_AUTH_THRESHOLD, 5);
            configMap.put(KEY_ABNORMAL_TRAFFIC_BYTES, 500_000L);
            configMap.put(KEY_PORT_SCAN_THRESHOLD, 4);
            configMap.put(KEY_AUTO_BLOCK_RISK_THRESHOLD, 80);
            configMap.put(KEY_NOTIFICATIONS_ENABLED, true);
            configMap.put(KEY_SUSPICIOUS_RATIO, 0.22);
            configMap.put(KEY_SIMULATION_SCENARIO, SimulationScenario.MULTI_VECTOR_THREATS);
            configMap.put(KEY_TIME_WINDOW_SECONDS, 30);
            configMap.put(KEY_AUTO_BLOCK_EXPIRATION_SECONDS, 60);
            configMap.put(KEY_CORRELATION_THRESHOLD, 3);
            configMap.put(KEY_DARK_THEME, true);
        } finally {
            lock.writeLock().unlock();
        }
    }

    public int getInt(String key, int defaultValue) {
        lock.readLock().lock();
        try {
            Object val = configMap.get(key);
            return val instanceof Number n ? n.intValue() : defaultValue;
        } finally {
            lock.readLock().unlock();
        }
    }

    public long getLong(String key, long defaultValue) {
        lock.readLock().lock();
        try {
            Object val = configMap.get(key);
            return val instanceof Number n ? n.longValue() : defaultValue;
        } finally {
            lock.readLock().unlock();
        }
    }

    public double getDouble(String key, double defaultValue) {
        lock.readLock().lock();
        try {
            Object val = configMap.get(key);
            return val instanceof Number n ? n.doubleValue() : defaultValue;
        } finally {
            lock.readLock().unlock();
        }
    }

    public boolean getBoolean(String key, boolean defaultValue) {
        lock.readLock().lock();
        try {
            Object val = configMap.get(key);
            return val instanceof Boolean b ? b : defaultValue;
        } finally {
            lock.readLock().unlock();
        }
    }

    public void set(String key, Object value) {
        lock.writeLock().lock();
        try {
            configMap.put(key, value);
        } finally {
            lock.writeLock().unlock();
        }
    }

    public Map<String, Object> snapshot() {
        lock.readLock().lock();
        try {
            return Collections.unmodifiableMap(new HashMap<>(configMap));
        } finally {
            lock.readLock().unlock();
        }
    }

    public int getVirtualHostCount() {
        return getInt(KEY_VIRTUAL_HOST_COUNT, 6);
    }

    public void setVirtualHostCount(int count) {
        set(KEY_VIRTUAL_HOST_COUNT, Math.max(1, Math.min(32, count)));
    }

    public int getSimulationSpeedMs() {
        return getInt(KEY_SIMULATION_SPEED_MS, 120);
    }

    public void setSimulationSpeedMs(int speedMs) {
        set(KEY_SIMULATION_SPEED_MS, Math.max(10, Math.min(5000, speedMs)));
    }

    public int getWorkerPoolSize() {
        return getInt(KEY_WORKER_POOL_SIZE, 4);
    }

    public void setWorkerPoolSize(int poolSize) {
        set(KEY_WORKER_POOL_SIZE, Math.max(1, Math.min(32, poolSize)));
    }

    public int getFailedAuthThreshold() {
        return getInt(KEY_FAILED_AUTH_THRESHOLD, 5);
    }

    public void setFailedAuthThreshold(int threshold) {
        set(KEY_FAILED_AUTH_THRESHOLD, Math.max(2, Math.min(50, threshold)));
    }

    public long getAbnormalTrafficBytesThreshold() {
        return getLong(KEY_ABNORMAL_TRAFFIC_BYTES, 500_000L);
    }

    public void setAbnormalTrafficBytesThreshold(long bytes) {
        set(KEY_ABNORMAL_TRAFFIC_BYTES, Math.max(10_000L, bytes));
    }

    public int getPortScanThreshold() {
        return getInt(KEY_PORT_SCAN_THRESHOLD, 4);
    }

    public void setPortScanThreshold(int threshold) {
        set(KEY_PORT_SCAN_THRESHOLD, Math.max(2, Math.min(50, threshold)));
    }

    public int getAutoBlockRiskThreshold() {
        return getInt(KEY_AUTO_BLOCK_RISK_THRESHOLD, 80);
    }

    public void setAutoBlockRiskThreshold(int threshold) {
        set(KEY_AUTO_BLOCK_RISK_THRESHOLD, Math.max(50, Math.min(100, threshold)));
    }

    public boolean isNotificationsEnabled() {
        return getBoolean(KEY_NOTIFICATIONS_ENABLED, true);
    }

    public void setNotificationsEnabled(boolean enabled) {
        set(KEY_NOTIFICATIONS_ENABLED, enabled);
    }

    public double getSuspiciousTrafficRatio() {
        return getDouble(KEY_SUSPICIOUS_RATIO, 0.22);
    }

    public void setSuspiciousTrafficRatio(double ratio) {
        set(KEY_SUSPICIOUS_RATIO, Math.max(0.01, Math.min(0.90, ratio)));
    }

    public SimulationScenario getSimulationScenario() {
        lock.readLock().lock();
        try {
            Object val = configMap.get(KEY_SIMULATION_SCENARIO);
            return val instanceof SimulationScenario s ? s : SimulationScenario.MULTI_VECTOR_THREATS;
        } finally {
            lock.readLock().unlock();
        }
    }

    public void setSimulationScenario(SimulationScenario scenario) {
        if (scenario != null) {
            set(KEY_SIMULATION_SCENARIO, scenario);
        }
    }

    public int getTimeWindowSeconds() {
        return getInt(KEY_TIME_WINDOW_SECONDS, 30);
    }

    public void setTimeWindowSeconds(int seconds) {
        set(KEY_TIME_WINDOW_SECONDS, Math.max(5, Math.min(600, seconds)));
    }

    public int getAutoBlockExpirationSeconds() {
        return getInt(KEY_AUTO_BLOCK_EXPIRATION_SECONDS, 60);
    }

    public void setAutoBlockExpirationSeconds(int seconds) {
        set(KEY_AUTO_BLOCK_EXPIRATION_SECONDS, Math.max(0, Math.min(3600, seconds)));
    }

    public int getCorrelationThreshold() {
        return getInt(KEY_CORRELATION_THRESHOLD, 3);
    }

    public void setCorrelationThreshold(int threshold) {
        set(KEY_CORRELATION_THRESHOLD, Math.max(2, Math.min(50, threshold)));
    }

    public boolean isDarkTheme() {
        return getBoolean(KEY_DARK_THEME, true);
    }

    public void setDarkTheme(boolean darkTheme) {
        set(KEY_DARK_THEME, darkTheme);
    }
}
