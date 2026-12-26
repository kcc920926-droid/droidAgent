package me.hyunseob.droidpod;

final class HealthRulesTest {
    static void run() {
        battery();
        thermal();
        cooldown();
    }

    private static void battery() {
        Check.eq(15, HealthRules.batteryPercent(15, 100), "15%");
        Check.eq(50, HealthRules.batteryPercent(1, 2), "50%");
        Check.eq(-1, HealthRules.batteryPercent(-1, 100), "negative level invalid");
        Check.eq(-1, HealthRules.batteryPercent(10, 0), "zero scale invalid");
        Check.eq(-1, HealthRules.batteryPercent(101, 100), "over-scale invalid");

        Check.that(HealthRules.isLowBattery(15, 100, false), "15% unplugged is low");
        Check.that(!HealthRules.isLowBattery(16, 100, false), "16% unplugged is ok");
        Check.that(!HealthRules.isLowBattery(5, 100, true), "5% charging does not alert");
    }

    private static void thermal() {
        Check.that(!HealthRules.isOverheating(419), "41.9C ok");
        Check.that(HealthRules.isOverheating(420), "42.0C overheats");
        Check.eq("42.5°C", HealthRules.formatBatteryTemp(425), "formatted temp");
    }

    private static void cooldown() {
        HealthRules.CooldownTracker tracker = new HealthRules.CooldownTracker(1000L);
        Check.that(tracker.shouldSend("battery_low", 100L), "first send allowed");
        Check.that(!tracker.shouldSend("battery_low", 500L), "within cooldown suppressed");
        Check.that(tracker.shouldSend("battery_overheat", 500L), "different kind allowed");
        Check.that(tracker.shouldSend("battery_low", 1100L), "after cooldown allowed");
        tracker.reset();
        Check.that(tracker.shouldSend("battery_low", 1150L), "reset clears cooldown");
    }
}
