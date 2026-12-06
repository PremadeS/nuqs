// Tests for the human-gated scan.start and scan.wifi MCP tools.

package mcp

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/nuqs-org/nuqs/internal/approve"
	"github.com/nuqs-org/nuqs/internal/store"
)

type fakeScanner struct {
	called int
	got    ScanParams
}

func (f *fakeScanner) Scan(_ context.Context, p ScanParams) (ScanResult, error) {
	f.called++
	f.got = p
	id := int64(41)
	if p.WiFi {
		id = 42
	}
	return ScanResult{ScanID: id, Status: "completed", Hosts: 1, Findings: 2, APs: 0, Summary: "saved"}, nil
}

func scanServer(t *testing.T, policy approve.Policy) (*Server, *approve.Service, *fakeScanner) {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ap := approve.New(st, policy)
	fs := &fakeScanner{}
	srv := New(Config{Version: "test", Store: st, Approve: ap, Scanner: fs})
	return srv, ap, fs
}

func pendingApprovalID(t *testing.T, res CallToolResult) string {
	t.Helper()
	var p struct {
		Pending  bool `json:"pending"`
		Approval struct {
			ID string `json:"id"`
		} `json:"approval"`
	}
	if err := json.Unmarshal([]byte(res.Content[0].Text), &p); err != nil {
		t.Fatalf("parse pending result %q: %v", res.Content[0].Text, err)
	}
	if !p.Pending || p.Approval.ID == "" {
		t.Fatalf("expected a pending approval, got %q", res.Content[0].Text)
	}
	return p.Approval.ID
}

func TestScanStartRequiresApprovalThenRuns(t *testing.T) {
	srv, ap, fs := scanServer(t, approve.Policy{})

	// First call: no approval yet -> pending, scanner untouched.
	res := callTool(t, srv, "scan.start", map[string]any{"target": "127.0.0.1", "ports": "22,80"})
	if res.IsError {
		t.Fatalf("scan.start pending returned error: %s", res.Content[0].Text)
	}
	if fs.called != 0 {
		t.Fatalf("scanner ran before approval (called=%d)", fs.called)
	}
	apID := pendingApprovalID(t, res)

	// Human approves the target scope.
	if _, err := ap.Decide(apID, "operator", true, "lab host"); err != nil {
		t.Fatalf("Decide: %v", err)
	}

	// Second call with the approval runs the scan exactly once.
	res = callTool(t, srv, "scan.start", map[string]any{"target": "127.0.0.1", "ports": "22,80", "approval_id": apID})
	if res.IsError {
		t.Fatalf("approved scan.start returned error: %s", res.Content[0].Text)
	}
	if fs.called != 1 {
		t.Fatalf("scanner called %d times, want 1", fs.called)
	}
	if fs.got.Target != "127.0.0.1" || fs.got.WiFi {
		t.Fatalf("scanner got %+v, want target 127.0.0.1, non-wifi", fs.got)
	}
}

func TestScanWiFiGatedAndFlaggedWiFi(t *testing.T) {
	srv, ap, fs := scanServer(t, approve.Policy{})

	res := callTool(t, srv, "scan.wifi", map[string]any{"ssids": "LabAP"})
	apID := pendingApprovalID(t, res)
	if fs.called != 0 {
		t.Fatalf("wifi scanner ran before approval")
	}
	if _, err := ap.Decide(apID, "operator", true, "ok"); err != nil {
		t.Fatalf("Decide: %v", err)
	}
	res = callTool(t, srv, "scan.wifi", map[string]any{"ssids": "LabAP", "approval_id": apID})
	if res.IsError {
		t.Fatalf("approved scan.wifi returned error: %s", res.Content[0].Text)
	}
	if fs.called != 1 || !fs.got.WiFi || fs.got.SSIDs != "LabAP" {
		t.Fatalf("scanner got %+v, want one wifi call for LabAP", fs.got)
	}
}

func TestScanBlockedInReadOnly(t *testing.T) {
	srv, _, fs := scanServer(t, approve.Policy{ReadOnly: true})
	res := callTool(t, srv, "scan.start", map[string]any{"target": "127.0.0.1"})
	if !res.IsError {
		t.Fatalf("read-only mode should refuse scan.start, got %s", res.Content[0].Text)
	}
	if fs.called != 0 {
		t.Fatalf("scanner ran in read-only mode")
	}
}

func TestScanToolsAbsentWithoutScanner(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	srv := New(Config{Version: "test", Store: st, Approve: approve.New(st, approve.Policy{})})
	for _, tool := range srv.Tools() {
		if tool.Name == "scan.start" || tool.Name == "scan.wifi" {
			t.Fatalf("scan tools should be absent when no Scanner is configured")
		}
	}
}
