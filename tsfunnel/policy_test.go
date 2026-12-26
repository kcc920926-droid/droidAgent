package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNormalizeClientPolicy(t *testing.T) {
	if pol, err := normalizeClientPolicy(nil); err != nil || pol != nil {
		t.Fatalf("nil policy: got (%v, %v)", pol, err)
	}
	if pol, err := normalizeClientPolicy(&ClientPolicy{Profile: "full"}); err != nil || pol != nil {
		t.Fatalf("empty full policy should collapse to nil: got (%v, %v)", pol, err)
	}
	pol, err := normalizeClientPolicy(&ClientPolicy{
		Profile:          "STANDARD",
		DenyCapabilities: []string{"clipboard", "OPEN_URL", "clipboard"},
		AllowedApps:      []string{"com.example.b", "com.example.a.*", "com.example.b"},
		BlockedApps:      []string{"com.bank.app"},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if pol.Profile != PolicyProfileStandard {
		t.Fatalf("profile = %q", pol.Profile)
	}
	if len(pol.DenyCapabilities) != 2 || pol.DenyCapabilities[0] != "clipboard" || pol.DenyCapabilities[1] != "open_url" {
		t.Fatalf("deny = %v", pol.DenyCapabilities)
	}
	if len(pol.AllowedApps) != 2 || pol.AllowedApps[0] != "com.example.a.*" || pol.AllowedApps[1] != "com.example.b" {
		t.Fatalf("allowed = %v", pol.AllowedApps)
	}

	for name, bad := range map[string]*ClientPolicy{
		"unknown profile": {Profile: "admin"},
		"unknown cap":     {Profile: "full", DenyCapabilities: []string{"root"}},
		"bad package":     {Profile: "full", AllowedApps: []string{"not a pkg"}},
		"single segment":  {Profile: "full", BlockedApps: []string{"kakao"}},
	} {
		if _, err := normalizeClientPolicy(bad); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestClientPolicyToolAndActionEnforcement(t *testing.T) {
	std := &ClientPolicy{Profile: PolicyProfileStandard}
	if ok, _ := std.allowTool("scripts", map[string]any{"action": "list"}); !ok {
		t.Fatal("standard must allow scripts list")
	}
	if ok, _ := std.allowTool("scripts", map[string]any{"action": "save"}); ok {
		t.Fatal("standard must block scripts save")
	}
	if ok, _ := std.allowTool("files", map[string]any{"action": "write"}); ok {
		t.Fatal("standard must block files write")
	}
	if ok, _ := std.allowTool("files", map[string]any{"action": "list"}); !ok {
		t.Fatal("standard must allow files list")
	}
	if ok, _ := std.allowTool("update", nil); ok {
		t.Fatal("standard must block update")
	}
	if ok, _ := std.allowAction("click", nil); !ok {
		t.Fatal("standard must allow click")
	}
	if ok, _ := std.allowAction("clipboard", map[string]any{"action": "read"}); ok {
		t.Fatal("standard must block clipboard")
	}
	if ok, _ := std.allowAction("key", map[string]any{"key": "paste"}); ok {
		t.Fatal("standard must block key paste")
	}
	if ok, _ := std.allowAction("key", map[string]any{"key": "enter"}); !ok {
		t.Fatal("standard must allow key enter")
	}
	if ok, _ := std.allowAction("reply_notification", nil); ok {
		t.Fatal("standard must block reply_notification")
	}

	ro := &ClientPolicy{Profile: PolicyProfileReadOnly, DenyCapabilities: []string{"files", "notifications_read"}}
	if ok, _ := ro.allowTool("request_control", nil); ok {
		t.Fatal("read_only must block request_control")
	}
	if ok, _ := ro.allowTool("files", map[string]any{"action": "list"}); ok {
		t.Fatal("denied files must block files list")
	}
	if ok, _ := ro.allowAction("get_tree", nil); !ok {
		t.Fatal("read_only must allow get_tree")
	}
	if ok, _ := ro.allowAction("get_notifications", nil); ok {
		t.Fatal("denied notifications_read must block get_notifications")
	}
	if ok, _ := ro.allowAction("click", nil); ok {
		t.Fatal("read_only must block click")
	}
	if ok, _ := ro.allowAction("open_url", nil); ok {
		t.Fatal("read_only must block open_url")
	}
}

func TestClientPolicyInRunAndControlAndEnvelope(t *testing.T) {
	const secret = "policy-test-secret"
	recv := newLocalLink(secret)
	var seenEnv map[string]any
	phoneSrv := httptest.NewServer(recv.handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		seenEnv = req
		w.WriteHeader(http.StatusOK)
		if req["action"] == "get_tree" {
			_, _ = w.Write([]byte(`{"ok":true,"result":{"nodes":[]}}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true,"result":{"outcome":"sent"}}`))
	})))
	defer phoneSrv.Close()

	app := newApp(t.TempDir(), phoneSrv.URL+"/rpc", secret)

	// Seed a client directly.
	app.mu.Lock()
	app.state.Clients["c1"] = OAuthClient{ClientID: "c1", ClientName: "Muse"}
	_ = app.saveStateLocked()
	app.mu.Unlock()

	// Set read_only policy via /control/client-policy (through sealed local link).
	body, _ := json.Marshal(map[string]any{
		"client_id": "c1",
		"policy": map[string]any{
			"profile":      "read_only",
			"allowed_apps": []string{"com.android.calculator2"},
			"blocked_apps": []string{"com.kakao.talk"},
		},
	})
	ctrlSrv := httptest.NewServer(app.controlHandler())
	defer ctrlSrv.Close()
	sender := newLocalLink(secret)
	status, rawResp, lerr := sender.call(context.Background(), http.DefaultClient, ctrlSrv.URL+"/control/client-policy", http.MethodPost, body)
	if lerr != nil || status != 200 {
		t.Fatalf("client-policy status=%d err=%v body=%s", status, lerr, string(rawResp))
	}

	// Verify /control/status reports the policy.
	app.mu.Lock()
	app.state.Tokens[tokenHash("tok1")] = TokenRecord{ClientID: "c1"}
	app.mu.Unlock()
	st := app.controlStatus()
	if len(st.Clients) != 1 || st.Clients[0].Policy == nil || st.Clients[0].Policy.Profile != PolicyProfileReadOnly {
		t.Fatalf("control status missing policy: %+v", st.Clients)
	}

	// Verify read action passes and carries client app lists on the sealed envelope.
	ctx := withCaller(context.Background(), rpcCaller{ClientID: "c1", ClientName: "Muse"})
	resp := app.handleRPC(ctx, map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{
			"name":      "run",
			"arguments": map[string]any{"target": "phone", "code": "return phone.read()"},
		},
	})
	if res, _ := resp["result"].(map[string]any); res["isError"] == true {
		t.Fatalf("read_only phone.read() failed: %v", res)
	}
	if seenEnv["client_allowed_apps"] == nil || seenEnv["client_blocked_apps"] == nil {
		t.Fatalf("expected app policy arrays on RPC envelope: %+v", seenEnv)
	}

	// Verify mutating action inside run is aborted with permission_denied and not sent.
	seenEnv = nil
	resp2 := app.handleRPC(ctx, map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{
			"name":      "run",
			"arguments": map[string]any{"target": "phone", "code": "phone.click('OK')"},
		},
	})
	if seenEnv != nil {
		t.Fatalf("phone.click should not have reached phone RPC, got %+v", seenEnv)
	}
	res2, _ := resp2["result"].(map[string]any)
	content2, _ := res2["content"].([]map[string]any)
	txt, _ := content2[0]["text"].(string)
	if !strings.Contains(txt, "permission_denied") || !strings.Contains(txt, "not_sent") {
		t.Fatalf("expected permission_denied/not_sent, got %s", txt)
	}

	// Verify HTTP /files POST & GET obey policy.
	if ok, _ := app.checkFileHTTPPolicy("c1", http.MethodPost); ok {
		t.Fatal("read_only must reject POST /files")
	}
	if ok, _ := app.checkFileHTTPPolicy("c1", http.MethodGet); !ok {
		t.Fatal("read_only without files denial should allow GET /files")
	}
	reqUp := httptest.NewRequest(http.MethodPost, "/files", bytes.NewReader([]byte("x")))
	reqUp.Header.Set("Authorization", "Bearer tok1")
	recUp := httptest.NewRecorder()
	app.handleFileUpload(recUp, reqUp)
	if recUp.Code != http.StatusForbidden {
		t.Fatalf("POST /files expected 403, got %d: %s", recUp.Code, recUp.Body.String())
	}
}

func TestDefaultClientProfileAndConsentSelection(t *testing.T) {
	app, _, srv := newTestApp(t)
	ctrlSrv := httptest.NewServer(app.controlHandler())
	defer ctrlSrv.Close()
	sender := newLocalLink("secret")

	// Set default profile to standard via sealed control API.
	body, _ := json.Marshal(map[string]any{"profile": "standard"})
	status, rawResp, lerr := sender.call(context.Background(), http.DefaultClient, ctrlSrv.URL+"/control/default-policy", http.MethodPost, body)
	if lerr != nil || status != 200 {
		t.Fatalf("default-policy status=%d err=%v body=%s", status, lerr, string(rawResp))
	}
	if got := app.controlStatus().DefaultClientProfile; got != PolicyProfileStandard {
		t.Fatalf("control status default_client_profile = %q, want standard", got)
	}

	// Client 1 approves without explicit client_profile -> inherits standard.
	id1 := registerClient(t, srv, testRedirect)
	form1 := authorizeForm(id1, testCode)
	resp1, _ := postAuthorize(t, srv, form1)
	if resp1.StatusCode != http.StatusFound {
		t.Fatalf("authorize 1 status=%d", resp1.StatusCode)
	}
	if p := app.clientPolicy(id1); p == nil || p.Profile != PolicyProfileStandard {
		t.Fatalf("client 1 expected standard policy, got %+v", p)
	}

	// Client 2 explicitly selects read_only on consent page.
	id2 := registerClient(t, srv, testRedirect)
	form2 := authorizeForm(id2, testCode)
	form2.Set("client_profile", "read_only")
	resp2, _ := postAuthorize(t, srv, form2)
	if resp2.StatusCode != http.StatusFound {
		t.Fatalf("authorize 2 status=%d", resp2.StatusCode)
	}
	if p := app.clientPolicy(id2); p == nil || p.Profile != PolicyProfileReadOnly {
		t.Fatalf("client 2 expected read_only policy, got %+v", p)
	}
}
