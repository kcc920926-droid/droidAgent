package me.hyunseob.droidpod;

import android.content.Context;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.SystemClock;
import android.util.Log;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import org.json.JSONObject;

/** The one way a notification leaves the phone for the user's webhook, and the test delivery. */
final class Webhooks {
    private static final String TAG = "DroidPod";

    private static final int WEBHOOK_MAX_TEXT = 4000;
    private static final int WEBHOOK_MAX_TITLE = 300;
    private static final HealthRules.CooldownTracker healthCooldown =
            new HealthRules.CooldownTracker(HealthRules.DEFAULT_COOLDOWN_MS);
    private static final HealthRules.CooldownTracker securityCooldown =
            new HealthRules.CooldownTracker(HealthRules.SECURITY_COOLDOWN_MS);

    static void resetHealthCooldownForTest() {
        healthCooldown.reset();
        securityCooldown.reset();
    }

    /**
     * Hands webhook deliveries to tsfunnel one at a time. The queue is short
     * and drops its oldest entry: while tsfunnel is restarting, notifications
     * are not piled up to be sent late.
     */
    private static final ExecutorService webhookPool = new ThreadPoolExecutor(1, 1, 0L, TimeUnit.MILLISECONDS,
            new ArrayBlockingQueue<>(64), r -> {
                Thread t = new Thread(r, "droidpod-webhook");
                t.setDaemon(true);
                return t;
            }, new ThreadPoolExecutor.DiscardOldestPolicy());

    /** An entry is a package name, or a prefix ending in ".*", as in {@link SensitiveApps}. */
    static boolean matchesPackageFilter(String filter, String pkg) {
        if (filter == null || filter.trim().isEmpty()) return true;
        for (String entry : filter.split("[,\\s]+")) {
            if (SensitiveApps.entryCovers(entry, pkg)) return true;
        }
        return false;
    }

    /**
     * Pushes one notification to the configured webhook, unless something
     * says it must stay on the phone. All of the rules are here, in front of
     * the only code that hands a notification to tsfunnel: no webhook while
     * paused, none for an app behind Sensitive App Guard, none for DroidPod
     * itself, and none for an app outside the user's package filter.
     *
     * @param notification id, package, title, text, timestamp, replyable and
     *     optionally room and reply_key
     * @return whether the notification was accepted for delivery
     */
    public static boolean dispatchNotificationWebhook(Context ctx, JSONObject notification) {
        Context app = ctx.getApplicationContext();
        String url = Prefs.webhookUrl(app);
        if (url.isEmpty()) return false;
        String pkg = notification.optString("package", "");
        if (pkg.isEmpty() || BridgeService.PACKAGE.equals(pkg)) return false;
        if (Prefs.isPaused(app) || TakeControl.blocked(app)) return false;
        if (Prefs.sensitiveGuardEnabled(app) && Prefs.sensitiveApps(app).covers(pkg)) return false;
        if (!matchesPackageFilter(Prefs.webhookPackages(app), pkg)) return false;
        String secret = Prefs.webhookSecret(app);

        webhookPool.execute(() -> {
            try {
                // Both switches may have been flipped while this waited its turn.
                if (Prefs.isPaused(app) || TakeControl.blocked(app)) return;
                if (Prefs.sensitiveGuardEnabled(app) && Prefs.sensitiveApps(app).covers(pkg)) return;
                notification.put("app", appLabel(app, pkg));
                notification.put("title", clip(notification.optString("title", ""), WEBHOOK_MAX_TITLE));
                notification.put("text", clip(notification.optString("text", ""), WEBHOOK_MAX_TEXT));
                JSONObject req = new JSONObject();
                req.put("url", url);
                req.put("secret", secret);
                req.put("event", "notification");
                req.put("notification", notification);
                ControlClient.controlCall("POST", "/control/webhook", req, 4000);
            } catch (Exception e) {
                // tsfunnel is starting or restarting. The class name only: the
                // message could quote the request.
                Log.w(TAG, "webhook handoff failed: " + e.getClass().getSimpleName());
            }
        });
        return true;
    }

    /**
     * Sends a test event to the saved webhook and waits for the receiver's
     * answer. Blocking; call it off the main thread.
     *
     * @return whether the receiver accepted it; {@link BridgeState#webhookLast} says what happened
     */
    public static boolean sendTestWebhook(Context ctx) {
        Context app = ctx.getApplicationContext();
        boolean ok = false;
        String line;
        try {
            JSONObject req = new JSONObject();
            req.put("url", Prefs.webhookUrl(app));
            req.put("secret", Prefs.webhookSecret(app));
            req.put("event", "test");
            req.put("wait", true);
            // tsfunnel gives the receiver 8 seconds.
            JSONObject res = ControlClient.controlCall("POST", "/control/webhook", req, 12000);
            ok = res.optBoolean("ok", false);
            line = describeDelivery(app, "test", ok, res.optInt("status", 0), res.optString("error", ""), 0);
        } catch (Exception e) {
            line = app.getString(R.string.webhook_test_server_starting);
        }
        boolean accepted = ok;
        String result = line;
        BridgeState.update(bs -> {
            bs.webhookLastOk = accepted;
            bs.webhookLast = result;
        });
        return ok;
    }

    /**
     * Dispatches a spare-phone health alert (no user or app content) with
     * per-kind cooldown suppression. Works even while paused.
     */
    static boolean dispatchHealthAlert(Context ctx, String kind, String level, String message) {
        return dispatchHealthAlertWithTracker(ctx, kind, level, message, kind, healthCooldown);
    }

    static boolean dispatchSecurityBlockAlert(Context ctx, String clientName, String tool, String code) {
        String who = (clientName == null || clientName.trim().isEmpty()) ? "Agent" : clientName.trim();
        String what = (tool == null || tool.trim().isEmpty()) ? "unknown_tool" : tool.trim();
        String why = (code == null || code.trim().isEmpty()) ? "blocked" : code.trim();
        return dispatchHealthAlertWithTracker(ctx, "security_block", "warn",
                who + " blocked on " + what + " (" + why + ").",
                "security_block:" + why, securityCooldown);
    }

    private static boolean dispatchHealthAlertWithTracker(Context ctx, String kind, String level,
            String message, String cooldownKey, HealthRules.CooldownTracker tracker) {
        if (ctx == null) return false;
        Context app = ctx.getApplicationContext();
        String url = Prefs.healthWebhookUrl(app);
        if (url.isEmpty()) return false;
        if (!tracker.shouldSend(cooldownKey, SystemClock.elapsedRealtime())) return false;
        String device = deviceLabel(app);

        webhookPool.execute(() -> {
            try {
                JSONObject health = new JSONObject();
                health.put("kind", kind);
                health.put("level", level);
                health.put("message", clip(message, 600));
                health.put("device", device);
                JSONObject req = new JSONObject();
                req.put("url", url);
                req.put("event", "health");
                req.put("health", health);
                ControlClient.controlCall("POST", "/control/webhook", req, 4000);
            } catch (Exception e) {
                Log.w(TAG, "health webhook handoff failed: " + e.getClass().getSimpleName());
            }
        });
        return true;
    }

    static boolean sendTestHealthWebhook(Context ctx) {
        Context app = ctx.getApplicationContext();
        boolean ok = false;
        String line;
        try {
            JSONObject health = new JSONObject();
            health.put("kind", "test");
            health.put("level", "info");
            health.put("message", "Health webhook test from DroidPod.");
            health.put("device", deviceLabel(app));
            JSONObject req = new JSONObject();
            req.put("url", Prefs.healthWebhookUrl(app));
            req.put("event", "health");
            req.put("health", health);
            req.put("wait", true);
            JSONObject res = ControlClient.controlCall("POST", "/control/webhook", req, 12000);
            ok = res.optBoolean("ok", false);
            line = describeDelivery(app, "test", ok, res.optInt("status", 0), res.optString("error", ""), 0);
        } catch (Exception e) {
            line = app.getString(R.string.webhook_test_server_starting);
        }
        boolean accepted = ok;
        String result = line;
        BridgeState.update(bs -> {
            bs.healthWebhookLastOk = accepted;
            bs.healthWebhookLast = result;
        });
        return ok;
    }

    private static String deviceLabel(Context app) {
        String host = app.getSharedPreferences(Prefs.PREFS, Context.MODE_PRIVATE)
                .getString(Prefs.KEY_HOSTNAME, Prefs.DEFAULT_HOSTNAME);
        return (Build.MODEL == null || Build.MODEL.isEmpty()) ? host : host + " (" + Build.MODEL + ")";
    }

    static String describeDelivery(Context ctx, String event, boolean ok, int status, String error, long atSeconds) {
        boolean test = "test".equals(event);
        String line;
        if (ok) {
            line = ctx.getString(test ? R.string.webhook_delivery_test_ok : R.string.webhook_delivery_notification_ok, status);
        } else {
            String reason = error.isEmpty() ? ctx.getString(R.string.webhook_delivery_no_answer) : error;
            line = ctx.getString(test ? R.string.webhook_delivery_test_failed : R.string.webhook_delivery_notification_failed,
                    reason);
        }
        if (atSeconds > 0) {
            String time = new SimpleDateFormat("HH:mm", Locale.US).format(new Date(atSeconds * 1000));
            line = ctx.getString(R.string.webhook_delivery_with_time, line, time);
        }
        return line;
    }

    private static String clip(String s, int max) {
        return s.length() > max ? s.substring(0, max) + "…" : s;
    }

    private static String appLabel(Context ctx, String pkg) {
        try {
            PackageManager pm = ctx.getPackageManager();
            return pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0)).toString();
        } catch (Exception e) {
            return pkg;
        }
    }

    private Webhooks() {
    }
}
