package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestWebhookSlackAndHealthFormatting(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)

	// Non-Slack test payload keeps original shape (no text field).
	rawPlainTest, err := webhookBodyForHost(webhookRequest{Event: eventTest}, now, "hooks.example.com")
	if err != nil {
		t.Fatal(err)
	}
	var plainTest map[string]any
	_ = json.Unmarshal(rawPlainTest, &plainTest)
	if _, hasText := plainTest["text"]; hasText {
		t.Fatalf("non-Slack test payload must not include text: %s", string(rawPlainTest))
	}

	// Slack test payload includes text field.
	rawSlackTest, err := webhookBodyForHost(webhookRequest{Event: eventTest}, now, "hooks.slack.com")
	if err != nil {
		t.Fatal(err)
	}
	var slackTest map[string]any
	_ = json.Unmarshal(rawSlackTest, &slackTest)
	if txt, _ := slackTest["text"].(string); !strings.Contains(txt, "DroidPod") {
		t.Fatalf("Slack test payload missing text: %s", string(rawSlackTest))
	}

	// Slack notification payload includes readable text field.
	rawSlackNotif, err := webhookBodyForHost(webhookRequest{
		Event: eventNotification,
		Notification: &webhookNotification{
			App: "KakaoTalk", Title: "Mina", Text: "On my way",
		},
	}, now, "hooks.slack.com")
	if err != nil {
		t.Fatal(err)
	}
	var slackNotif map[string]any
	_ = json.Unmarshal(rawSlackNotif, &slackNotif)
	if txt, _ := slackNotif["text"].(string); !strings.Contains(txt, "KakaoTalk") || !strings.Contains(txt, "On my way") {
		t.Fatalf("Slack notification text wrong: %s", string(rawSlackNotif))
	}

	// Health event requires kind and message.
	if _, err := webhookBodyForHost(webhookRequest{Event: eventHealth}, now, "hooks.slack.com"); err == nil {
		t.Fatal("health event without payload must fail")
	}
	rawHealth, err := webhookBodyForHost(webhookRequest{
		Event:  eventHealth,
		Health: &webhookHealth{Kind: "battery_low", Level: "warn", Message: "12% unplugged", Device: "Galaxy S10"},
	}, now, "hooks.example.com")
	if err != nil {
		t.Fatal(err)
	}
	var healthOut map[string]any
	_ = json.Unmarshal(rawHealth, &healthOut)
	if txt, _ := healthOut["text"].(string); !strings.Contains(txt, "Galaxy S10") || !strings.Contains(txt, "battery_low") {
		t.Fatalf("health payload text wrong: %s", string(rawHealth))
	}
}

func TestHealthWebhookDeliversWhilePaused(t *testing.T) {
	app := newApp(t.TempDir(), "http://127.0.0.1:1/rpc", "secret")
	app.setPaused(true)
	// Test via handleControlWebhook HTTP status: health passes paused check (202 queued),
	// whereas notification returns 409 paused.
	bodyNotif, _ := json.Marshal(map[string]any{
		"url":          "https://hooks.slack.com/services/T/B/X",
		"event":        "notification",
		"notification": map[string]any{"id": "1", "package": "com.example", "title": "hi", "text": "secret"},
	})
	recN := httptest.NewRecorder()
	reqN := httptest.NewRequest(http.MethodPost, "/control/webhook", bytes.NewReader(bodyNotif))
	app.handleControlWebhook(recN, reqN)
	if recN.Code != http.StatusConflict {
		t.Fatalf("notification while paused expected 409, got %d: %s", recN.Code, recN.Body.String())
	}

	bodyHealth, _ := json.Marshal(map[string]any{
		"url":    "https://hooks.slack.com/services/T/B/X",
		"event":  "health",
		"health": map[string]any{"kind": "accessibility_unbound", "level": "error", "message": "disconnected"},
	})
	recH := httptest.NewRecorder()
	reqH := httptest.NewRequest(http.MethodPost, "/control/webhook", bytes.NewReader(bodyHealth))
	app.handleControlWebhook(recH, reqH)
	if recH.Code != http.StatusAccepted {
		t.Fatalf("health while paused expected 202, got %d: %s", recH.Code, recH.Body.String())
	}
}
