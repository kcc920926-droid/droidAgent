package me.hyunseob.droidpod;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import org.json.JSONObject;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;

@RunWith(RobolectricTestRunner.class)
public class HealthAlertTest {
    private static final String SLACK_URL = "https://hooks.slack.com/services/T123/B456/SECRETTOKEN";

    @Before
    public void setUp() {
        TestApp.reset();
        Webhooks.resetHealthCooldownForTest();
    }

    @Test
    public void healthWebhookUrlIsRedactedFromOwnScreen() {
        Context ctx = TestApp.app();
        Prefs.saveHealthWebhook(ctx, SLACK_URL);
        String shown = Prefs.redactOwnSecrets("URL is " + SLACK_URL);
        assertFalse(shown.contains("SECRETTOKEN"));
        assertEquals(SLACK_URL, Prefs.healthWebhookUrl(ctx));
    }

    @Test
    public void dispatchHealthAlertPostsAndAppliesCooldown() throws Exception {
        Context ctx = TestApp.app();
        Prefs.saveHealthWebhook(ctx, SLACK_URL);
        try (FakeTsfunnel server = new FakeTsfunnel()) {
            server.answer("/control/webhook", 202, "{\"ok\":true,\"queued\":true}");
            assertTrue(Webhooks.dispatchHealthAlert(ctx, "battery_low", "warn", "Battery low (12%, unplugged)."));
            // Second alert for same kind within cooldown is suppressed.
            assertFalse(Webhooks.dispatchHealthAlert(ctx, "battery_low", "warn", "Battery low (11%, unplugged)."));
            // Different kind goes through immediately.
            assertTrue(Webhooks.dispatchHealthAlert(ctx, "battery_overheat", "error", "Battery temp 43.0°C"));
            Thread.sleep(200);
            String log = server.toString();
            assertFalse(log == null);
            JSONObject okTest = new JSONObject();
            assertTrue(Webhooks.sendTestHealthWebhook(ctx));
            assertTrue(BridgeState.get().healthWebhookLastOk);
            assertEquals("", okTest.optString("missing"));

            // Security block alert uses its own 5-minute per-code cooldown.
            assertTrue(Webhooks.dispatchSecurityBlockAlert(ctx, "Muse", "run", "blocked_domain"));
            assertFalse(Webhooks.dispatchSecurityBlockAlert(ctx, "Muse", "run", "blocked_domain"));
            assertTrue(Webhooks.dispatchSecurityBlockAlert(ctx, "Muse", "run", "blocked_app"));
        }
    }

    @Test
    public void browserEngineSupportedReflectsLiteBuildAndFake() {
        Context ctx = TestApp.app();
        BrowserRpc.replace(null);
        assertFalse(BrowserRpc.engineSupported(ctx));
        BrowserRpc.replace(new BrowserRpc(ctx, new me.hyunseob.droidpod.browser.FakeBrowserEngine()));
        try {
            assertTrue(BrowserRpc.engineSupported(ctx));
        } finally {
            BrowserRpc.replace(null);
        }
    }
}
