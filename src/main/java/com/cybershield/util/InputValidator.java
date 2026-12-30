package com.cybershield.util;

import java.nio.file.Path;
import java.util.regex.Pattern;

public final class InputValidator {

    private static final Pattern IPV4_PATTERN = Pattern.compile(
            "^((25[0-5]|2[0-4]\\d|[01]?\\d\\d?)\\.){3}(25[0-5]|2[0-4]\\d|[01]?\\d\\d?)$");
    private static final Pattern SAFE_FILENAME = Pattern.compile("^[a-zA-Z0-9._-]+$");

    private InputValidator() {
    }

    public static boolean isValidIpv4(String ip) {
        return ip != null && IPV4_PATTERN.matcher(ip.trim()).matches();
    }

    public static String sanitizeText(String input, int maxLength) {
        if (input == null) {
            return "";
        }
        String cleaned = input.replaceAll("[\\r\\n\\t]", " ").trim();
        return cleaned.length() > maxLength ? cleaned.substring(0, maxLength) : cleaned;
    }

    public static Path validateSafeExportPath(Path targetPath) {
        if (targetPath == null) {
            throw new IllegalArgumentException("Target path must not be null");
        }
        if (targetPath.toString().contains("..")) {
            throw new IllegalArgumentException("Path traversal is not allowed: " + targetPath);
        }
        Path normalized = targetPath.toAbsolutePath().normalize();
        String fileName = normalized.getFileName() != null ? normalized.getFileName().toString() : "";
        if (fileName.isBlank() || !SAFE_FILENAME.matcher(fileName).matches()) {
            throw new IllegalArgumentException("Unsafe export filename: " + fileName);
        }
        return normalized;
    }
}
