package com.cybershield.util;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;

public final class TimeUtils {

    private static final DateTimeFormatter SHORT_TIME =
            DateTimeFormatter.ofPattern("HH:mm:ss.SSS").withZone(ZoneId.systemDefault());

    private static final DateTimeFormatter FULL_TIMESTAMP =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss").withZone(ZoneId.systemDefault());

    private TimeUtils() {
    }

    public static String formatShort(Instant instant) {
        return instant != null ? SHORT_TIME.format(instant) : "--:--:--";
    }

    public static String formatFull(Instant instant) {
        return instant != null ? FULL_TIMESTAMP.format(instant) : "-";
    }
}
