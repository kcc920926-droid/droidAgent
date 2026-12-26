package main

import (
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strings"
)

const (
	PolicyProfileFull     = "full"
	PolicyProfileStandard = "standard"
	PolicyProfileReadOnly = "read_only"

	maxPolicyListEntries = 100
	maxPolicyEntryLen    = 255
)

var validPolicyCapabilities = map[string]bool{
	"input":               true,
	"open_url":            true,
	"clipboard":           true,
	"notifications_read":  true,
	"notifications_write": true,
	"files":               true,
	"scripts_write":       true,
	"update":              true,
}

var policyPackageRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)*(\.[A-Za-z][A-Za-z0-9_]*|\.\*)$`)

// ClientPolicy defines per-client access limits managed solely by the phone
// owner via the sealed control API. A nil policy means full access.
type ClientPolicy struct {
	Profile          string   `json:"profile,omitempty"`
	DenyCapabilities []string `json:"deny_capabilities,omitempty"`
	AllowedApps      []string `json:"allowed_apps,omitempty"`
	BlockedApps      []string `json:"blocked_apps,omitempty"`
}

func (p *ClientPolicy) clone() *ClientPolicy {
	if p == nil {
		return nil
	}
	return &ClientPolicy{
		Profile:          p.Profile,
		DenyCapabilities: slices.Clone(p.DenyCapabilities),
		AllowedApps:      slices.Clone(p.AllowedApps),
		BlockedApps:      slices.Clone(p.BlockedApps),
	}
}

func (p *ClientPolicy) hasDeny(cap string) bool {
	if p == nil {
		return false
	}
	for _, c := range p.DenyCapabilities {
		if c == cap {
			return true
		}
	}
	return false
}

func (p *ClientPolicy) effectiveProfile() string {
	if p == nil || p.Profile == "" {
		return PolicyProfileFull
	}
	return p.Profile
}

func dedupSorted(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil
	}
	sort.Strings(out)
	return out
}

func normalizeClientPolicy(p *ClientPolicy) (*ClientPolicy, error) {
	if p == nil {
		return nil, nil
	}
	profile := strings.TrimSpace(strings.ToLower(p.Profile))
	if profile == "" {
		profile = PolicyProfileFull
	}
	switch profile {
	case PolicyProfileFull, PolicyProfileStandard, PolicyProfileReadOnly:
	default:
		return nil, fmt.Errorf("unknown policy profile %q (expected full, standard, or read_only)", p.Profile)
	}

	if len(p.DenyCapabilities) > maxPolicyListEntries {
		return nil, fmt.Errorf("deny_capabilities exceeds %d entries", maxPolicyListEntries)
	}
	deny := make([]string, 0, len(p.DenyCapabilities))
	for _, raw := range p.DenyCapabilities {
		cap := strings.TrimSpace(strings.ToLower(raw))
		if !validPolicyCapabilities[cap] {
			return nil, fmt.Errorf("unknown capability %q", raw)
		}
		deny = append(deny, cap)
	}
	deny = dedupSorted(deny)

	allowed, err := normalizeAppList("allowed_apps", p.AllowedApps)
	if err != nil {
		return nil, err
	}
	blocked, err := normalizeAppList("blocked_apps", p.BlockedApps)
	if err != nil {
		return nil, err
	}

	if profile == PolicyProfileFull && len(deny) == 0 && len(allowed) == 0 && len(blocked) == 0 {
		return nil, nil
	}
	return &ClientPolicy{
		Profile:          profile,
		DenyCapabilities: deny,
		AllowedApps:      allowed,
		BlockedApps:      blocked,
	}, nil
}

func normalizeAppList(field string, items []string) ([]string, error) {
	if len(items) > maxPolicyListEntries {
		return nil, fmt.Errorf("%s exceeds %d entries", field, maxPolicyListEntries)
	}
	out := make([]string, 0, len(items))
	for _, raw := range items {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		if len(entry) > maxPolicyEntryLen || !policyPackageRE.MatchString(entry) {
			return nil, fmt.Errorf("invalid %s entry %q", field, raw)
		}
		out = append(out, entry)
	}
	return dedupSorted(out), nil
}

func (a *App) clientPolicy(clientID string) *ClientPolicy {
	if clientID == "" {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	rec, ok := a.state.Clients[clientID]
	if !ok || rec.Policy == nil {
		return nil
	}
	return rec.Policy.clone()
}

func (p *ClientPolicy) allowTool(tool string, args map[string]any) (bool, string) {
	if p == nil {
		return true, ""
	}
	prof := p.effectiveProfile()
	switch tool {
	case "status", "help", "release", "screenshot", "run":
		return true, ""
	case "request_control":
		if prof == PolicyProfileReadOnly {
			return false, "This client has a read_only policy and cannot request control."
		}
		return true, ""
	case "scripts":
		action := optString(args, "action")
		if action == "save" || action == "delete" {
			if prof != PolicyProfileFull || p.hasDeny("scripts_write") {
				return false, "This client is not permitted to modify saved scripts."
			}
		}
		return true, ""
	case "files":
		if p.hasDeny("files") {
			return false, "This client is not permitted to access files."
		}
		action := optString(args, "action")
		if action == "write" || action == "copy" {
			if prof != PolicyProfileFull {
				return false, "This client is not permitted to write files to the phone."
			}
		}
		return true, ""
	case "update":
		if prof != PolicyProfileFull || p.hasDeny("update") {
			return false, "This client is not permitted to start app updates."
		}
		return true, ""
	}
	return true, ""
}

func (p *ClientPolicy) allowAction(action string, params map[string]any) (bool, string) {
	if p == nil {
		return true, ""
	}
	prof := p.effectiveProfile()
	switch action {
	case "get_tree", "find", "read_list", "wait", "list_apps":
		return true, ""
	case "get_notifications":
		if p.hasDeny("notifications_read") {
			return false, "This client is not permitted to read notifications."
		}
		return true, ""
	case "reply_notification", "notification_action":
		if prof != PolicyProfileFull || p.hasDeny("notifications_write") {
			return false, "This client is not permitted to reply to or trigger notifications."
		}
		return true, ""
	case "clipboard":
		if prof != PolicyProfileFull || p.hasDeny("clipboard") {
			return false, "This client is not permitted to access the clipboard."
		}
		return true, ""
	case "key":
		if optString(params, "key") == "paste" {
			if prof != PolicyProfileFull || p.hasDeny("clipboard") {
				return false, "This client is not permitted to paste from the clipboard."
			}
			return true, ""
		}
		if prof == PolicyProfileReadOnly || p.hasDeny("input") {
			return false, "This client is not permitted to send input to the phone."
		}
		return true, ""
	case "click", "type", "scroll", "drag", "pinch", "global_action", "open_app":
		if prof == PolicyProfileReadOnly || p.hasDeny("input") {
			return false, "This client is not permitted to control the phone."
		}
		return true, ""
	case "open_url":
		if prof == PolicyProfileReadOnly || p.hasDeny("open_url") {
			return false, "This client is not permitted to open URLs on the phone."
		}
		return true, ""
	}
	return true, ""
}

func (p *ClientPolicy) allowFileHTTP(method string) (bool, string) {
	if p == nil {
		return true, ""
	}
	if p.hasDeny("files") {
		return false, "This client is not permitted to access files."
	}
	if method == http.MethodPost && p.effectiveProfile() != PolicyProfileFull {
		return false, "This client is not permitted to upload files."
	}
	return true, ""
}

func (a *App) checkToolPolicy(clientID, tool string, args map[string]any) (bool, string) {
	return a.clientPolicy(clientID).allowTool(tool, args)
}

func (a *App) checkActionPolicy(clientID, action string, params map[string]any) (bool, string) {
	return a.clientPolicy(clientID).allowAction(action, params)
}

func (a *App) checkFileHTTPPolicy(clientID, method string) (bool, string) {
	return a.clientPolicy(clientID).allowFileHTTP(method)
}

func normalizeProfileName(raw string) (string, error) {
	p := strings.TrimSpace(strings.ToLower(raw))
	if p == "" {
		return PolicyProfileFull, nil
	}
	switch p {
	case PolicyProfileFull, PolicyProfileStandard, PolicyProfileReadOnly:
		return p, nil
	default:
		return "", fmt.Errorf("unknown policy profile %q (expected full, standard, or read_only)", raw)
	}
}

func (a *App) defaultClientProfile() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if p, err := normalizeProfileName(a.state.DefaultClientProfile); err == nil {
		return p
	}
	return PolicyProfileFull
}

// applyPairingPolicyLocked applies the consent-page profile (or the configured
// default) to a newly paired client. The caller holds a.mu.
func (a *App) applyPairingPolicyLocked(clientID, requestedProfile string) {
	chosen := strings.TrimSpace(strings.ToLower(requestedProfile))
	if chosen == "" {
		chosen = a.state.DefaultClientProfile
	}
	prof, err := normalizeProfileName(chosen)
	if err != nil {
		prof, _ = normalizeProfileName(a.state.DefaultClientProfile)
	}
	norm, err := normalizeClientPolicy(&ClientPolicy{Profile: prof})
	if err != nil {
		return
	}
	rec, ok := a.state.Clients[clientID]
	if !ok {
		return
	}
	rec.Policy = norm
	a.state.Clients[clientID] = rec
	_ = a.saveStateLocked()
}

func (a *App) controlDefaultPolicy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeControlJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method_not_allowed"})
		return
	}
	var body struct {
		Profile string `json:"profile"`
	}
	if !readControlBody(w, r, &body) {
		return
	}
	prof, err := normalizeProfileName(body.Profile)
	if err != nil {
		writeControlJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	a.mu.Lock()
	if prof == PolicyProfileFull {
		a.state.DefaultClientProfile = ""
	} else {
		a.state.DefaultClientProfile = prof
	}
	saveErr := a.saveStateLocked()
	a.mu.Unlock()
	if saveErr != nil {
		writeControlJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "persist_failed"})
		return
	}
	writeControlJSON(w, http.StatusOK, map[string]any{"ok": true, "default_client_profile": prof})
}

func (a *App) controlClientPolicy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeControlJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method_not_allowed"})
		return
	}
	var body struct {
		ClientID string        `json:"client_id"`
		Policy   *ClientPolicy `json:"policy"`
	}
	if !readControlBody(w, r, &body) {
		return
	}
	clientID := strings.TrimSpace(body.ClientID)
	if clientID == "" {
		writeControlJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "client_id is required"})
		return
	}
	normalized, err := normalizeClientPolicy(body.Policy)
	if err != nil {
		writeControlJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}

	a.mu.Lock()
	rec, ok := a.state.Clients[clientID]
	if !ok {
		a.mu.Unlock()
		writeControlJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "client_not_found"})
		return
	}
	rec.Policy = normalized
	a.state.Clients[clientID] = rec
	saveErr := a.saveStateLocked()
	a.mu.Unlock()

	// Cancel in-flight scripts so tightened policies apply immediately.
	a.cancelRuns(clientID)

	if saveErr != nil {
		writeControlJSON(w, http.StatusInternalServerError, map[string]any{
			"ok": false, "error": "persist_failed", "client_id": clientID,
		})
		return
	}
	writeControlJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"client_id": clientID,
		"policy":    normalized,
	})
}
