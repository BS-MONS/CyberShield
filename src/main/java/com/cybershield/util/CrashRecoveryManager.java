package com.cybershield.util;

import com.cybershield.config.AppDataManager;
import com.cybershield.config.VersionInfo;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;

public final class CrashRecoveryManager {

    private CrashRecoveryManager() {
    }

    public static void installGlobalHandler(AppDataManager appData) {
        Thread.setDefaultUncaughtExceptionHandler((thread, throwable) -> {
            AppDataManager.getLogger().severe("Uncaught exception in " + thread.getName() + ": " + throwable.getMessage());
            writeCrashReport(appData.getCrashDir(), thread.getName(), throwable);
        });
    }

    public static Path writeCrashReport(Path crashDir, String threadName, Throwable throwable) {
        String ts = Instant.now().toString().replace(":", "-");
        Path file = crashDir.resolve("crash-" + ts + ".txt");
        StringBuilder sb = new StringBuilder();
        sb.append("CyberShield Crash Report\n");
        sb.append("Version: ").append(VersionInfo.VERSION).append("\n");
        sb.append("Timestamp: ").append(Instant.now()).append("\n");
        sb.append("Thread: ").append(threadName).append("\n");
        sb.append("Java: ").append(System.getProperty("java.version")).append("\n");
        sb.append("OS: ").append(System.getProperty("os.name")).append("\n");
        sb.append("Exception: ").append(throwable.getClass().getName())
          .append(" - ").append(InputValidator.sanitizeText(throwable.getMessage(), 200)).append("\n");
        java.io.StringWriter sw = new java.io.StringWriter();
        throwable.printStackTrace(new java.io.PrintWriter(sw));
        sb.append(sw).append("\n");
        try {
            Files.createDirectories(crashDir);
            Files.writeString(file, sb.toString(), StandardCharsets.UTF_8);
        } catch (IOException ignored) {
        }
        return file;
    }
}
