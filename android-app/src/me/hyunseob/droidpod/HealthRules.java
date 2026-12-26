package me.hyunseob.droidpod;

import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

/**
 * Pure threshold and cooldown helpers for spare-phone health alerts
 * (low battery, overheating, accessibility disconnect, unexpected restart).
 * Plain Java so it runs in the JVM tests.
 */
final class HealthRules {
    static final int LOW_BATTERY_PCT = 15;
    static final int OVERHEAT_TENTHS_C = 420; // 42.0 C
    static final long DEFAULT_COOLDOWN_MS = 30L * 60L * 1000L; // 30 minutes
    static final long SECURITY_COOLDOWN_MS = 5L * 60L * 1000L; // 5 minutes

    private HealthRules() {
    }

    static int batteryPercent(int level, int scale) {
        if (level < 0 || scale <= 0 || level > scale) return -1;
        return (int) Math.round((level * 100.0) / scale);
    }

    static boolean isLowBattery(int level, int scale, boolean charging) {
        if (charging) return false;
        int pct = batteryPercent(level, scale);
        return pct >= 0 && pct <= LOW_BATTERY_PCT;
    }

    static boolean isOverheating(int temperatureTenthsC) {
        return temperatureTenthsC >= OVERHEAT_TENTHS_C;
    }

    static String formatBatteryTemp(int temperatureTenthsC) {
        return String.format(Locale.US, "%.1f°C", temperatureTenthsC / 10.0);
    }

    static final class CooldownTracker {
        private final long cooldownMs;
        private final Map<String, Long> lastSent = new HashMap<>();

        CooldownTracker(long cooldownMs) {
            this.cooldownMs = cooldownMs;
        }

        synchronized boolean shouldSend(String kind, long nowMs) {
            if (kind == null || kind.isEmpty()) return false;
            Long prev = lastSent.get(kind);
            if (prev != null && nowMs - prev < cooldownMs) return false;
            lastSent.put(kind, nowMs);
            return true;
        }

        synchronized void reset() {
            lastSent.clear();
        }
    }
}
