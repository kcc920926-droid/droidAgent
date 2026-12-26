package me.hyunseob.droidpod;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.os.SystemClock;
import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;

@RunWith(RobolectricTestRunner.class)
public class PolicyEnforcementTest {
    private Context ctx;
    private RpcDispatcher rpc;

    @Before
    public void setUp() {
        TestApp.reset();
        A11y.reset();
        ctx = TestApp.app();
        rpc = new RpcDispatcher(TestApp.service());
    }

    @Test
    public void openUrlEnforcesBlocklistAndAllowlist() throws Exception {
        Prefs.saveUrlFilter(ctx, DomainRules.MODE_BLOCKLIST, "*.blocked.example");
        JSONObject denied = rpc.dispatch("open_url",
                new JSONObject().put("url", "https://sub.blocked.example/pay"),
                SystemClock.uptimeMillis() + 5000, "TestAgent", 0);
        assertEquals("blocked_domain", denied.getString("error_code"));
        assertEquals("not_sent", denied.getString("outcome"));

        Prefs.saveUrlFilter(ctx, DomainRules.MODE_ALLOWLIST, "allowed.example, *.docs.example");
        JSONObject denied2 = rpc.dispatch("open_url",
                new JSONObject().put("url", "https://evil.example/"),
                SystemClock.uptimeMillis() + 5000, "TestAgent", 0);
        assertEquals("blocked_domain", denied2.getString("error_code"));
        assertEquals("not_sent", denied2.getString("outcome"));

        // An allowed domain passes the domain filter (fails later only because Robolectric has no browser).
        JSONObject allowed = rpc.dispatch("open_url",
                new JSONObject().put("url", "https://api.docs.example/guide"),
                SystemClock.uptimeMillis() + 5000, "TestAgent", 0);
        assertFalse(allowed.toString(), "blocked_domain".equals(allowed.optString("error_code")));
    }

    @Test
    public void openAppEnforcesClientAllowedAndBlockedApps() throws Exception {
        JSONObject blockedReq = new JSONObject()
                .put("app", "com.bank.sample")
                .put(RpcDispatcher.PARAM_CLIENT_BLOCKED_APPS, new JSONArray().put("com.bank.*"));
        JSONObject blockedResp = rpc.dispatch("open_app", blockedReq,
                SystemClock.uptimeMillis() + 5000, "Muse", 0);
        assertEquals("permission_denied", blockedResp.getString("error_code"));
        assertEquals("not_sent", blockedResp.getString("outcome"));

        JSONObject notAllowedReq = new JSONObject()
                .put("app", "com.other.app")
                .put(RpcDispatcher.PARAM_CLIENT_ALLOWED_APPS, new JSONArray().put("com.android.calculator2"));
        JSONObject notAllowedResp = rpc.dispatch("open_app", notAllowedReq,
                SystemClock.uptimeMillis() + 5000, "Pickle", 0);
        assertEquals("permission_denied", notAllowedResp.getString("error_code"));
        assertEquals("not_sent", notAllowedResp.getString("outcome"));
    }

    @Test
    public void globalGuardAllowlistBlocksUnlistedApps() {
        Prefs.saveSensitiveApps(ctx, SensitiveApps.of("com.android.calculator2"));
        Prefs.setGuardAllowlistMode(ctx, true);
        SensitiveApps rules = Prefs.sensitiveApps(ctx);
        assertTrue(rules.allowlistMode);
        assertFalse(rules.covers("com.android.calculator2"));
        assertTrue(rules.covers("com.kakao.talk"));
        assertTrue(rules.covers(BridgeService.PACKAGE));
    }

    @Test
    public void getTreeEnforcesClientBlockedApps() throws Exception {
        A11y ax = new A11y();
        PhoneAccessibilityService.instance = ax.service;
        ax.app("Bank", Node.of("com.bank.app", "View", 0, 0, 320, 470));
        ax.service.onServiceConnected();
        try {
            PhoneAccessibilityService.lastPackage = "com.bank.app";
            JSONObject req = new JSONObject()
                    .put(RpcDispatcher.PARAM_CLIENT_BLOCKED_APPS, new JSONArray().put("com.bank.*"));
            JSONObject resp = rpc.dispatch("get_tree", req,
                    SystemClock.uptimeMillis() + 5000, "Muse", 0);
            assertEquals("permission_denied", resp.getString("error_code"));
        } finally {
            ax.service.onDestroy();
        }
    }
}
