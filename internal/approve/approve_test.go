// Tests for independent tier classification, scope checks, Wi-Fi/RF gating,
// human-in-the-loop approval lifecycle, and mandatory audit logging.

package approve

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nuqs-org/nuqs/internal/engine"
	"github.com/nuqs-org/nuqs/internal/model"
	"github.com/nuqs-org/nuqs/internal/store"
)

func setupTestEnv(t *testing.T) (*store.Store, int64, int64) {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	netRun := &store.Run{
		Name:     "Lab network",
		Kind:     "quick",
		Targets:  []string{"10.0.0.0/24", "192.168.1.10-20", "lab.local"},
		Status:   store.Completed,
		Started:  time.Now().UTC(),
		Finished: time.Now().UTC(),
		Report: &engine.Report{
			Targets: []string{"10.0.0.0/24", "192.168.1.10-20", "lab.local"},
			Hosts: []model.Host{
				{Address: "10.0.0.5", Hostnames: []string{"redis.lab"}},
			},
		},
	}
	if err := st.Save(netRun); err != nil {
		t.Fatalf("Save netRun: %v", err)
	}

	wifiRun := &store.Run{
		Name:     "Lab Wi-Fi",
		Kind:     "wifi",
		Targets:  []string{"LabAP", "SecureAP"},
		Status:   store.Completed,
		Started:  time.Now().UTC(),
		Finished: time.Now().UTC(),
		Report: &engine.Report{
			Targets: []string{"LabAP", "SecureAP"},
			AccessPoints: []model.AccessPoint{
				{SSID: "LabAP", BSSID: "AA:BB:CC:DD:EE:01", Channel: 6, Band: "2.4 GHz", Security: "WPA2 Personal", PMF: model.PMFNone},
				{SSID: "SecureAP", BSSID: "AA:BB:CC:DD:EE:02", Channel: 36, Band: "5 GHz", Security: "WPA3 Personal", PMF: model.PMFRequired},
			},
		},
	}
	if err := st.Save(wifiRun); err != nil {
		t.Fatalf("Save wifiRun: %v", err)
	}
	return st, netRun.ID, wifiRun.ID
}

func TestClassifyFailClosedAndEscalation(t *testing.T) {
	if got := Classify("read.list_scans", nil); got != model.TierRead {
		t.Errorf("read.list_scans = %q, want read", got)
	}
	if got := Classify("check:redis-no-auth", nil); got != model.TierActiveNonDestructive {
		t.Errorf("check:redis-no-auth = %q, want active_non_destructive", got)
	}
	if got := Classify("redteam.stop_rf_check", nil); got != model.TierActiveNonDestructive {
		t.Errorf("redteam.stop_rf_check = %q, want active_non_destructive", got)
	}
	if got := Classify("redteam.start_rf_check", nil); got != model.TierSustainedRF {
		t.Errorf("redteam.start_rf_check = %q, want sustained_rf", got)
	}
	if got := Classify("mystery.tool", nil); got != model.TierDestructive {
		t.Errorf("unknown tool = %q, want destructive (fail closed)", got)
	}
	if got := Classify("redteam.verify_finding", map[string]any{"destructive": true}); got != model.TierDestructive {
		t.Errorf("destructive arg escalation = %q, want destructive", got)
	}
	if got := Classify("redteam.run_step", map[string]any{"mode": "deauth"}); got != model.TierSustainedRF {
		t.Errorf("deauth mode escalation = %q, want sustained_rf", got)
	}
}

func TestHostAndRFScope(t *testing.T) {
	st, netID, wifiID := setupTestEnv(t)
	netRun, _ := st.Run(netID)
	wifiRun, _ := st.Run(wifiID)

	for _, okTarget := range []string{"10.0.0.5", "10.0.0.5:6379", "10.0.0.99", "192.168.1.15", "redis.lab", "lab.local"} {
		if err := CheckHostScope(netRun, okTarget); err != nil {
			t.Errorf("CheckHostScope(%q) unexpected error: %v", okTarget, err)
		}
	}
	for _, badTarget := range []string{"", "8.8.8.8", "192.168.1.25", "evil.example.com"} {
		if err := CheckHostScope(netRun, badTarget); !errors.Is(err, ErrOutOfScope) {
			t.Errorf("CheckHostScope(%q) = %v, want ErrOutOfScope", badTarget, err)
		}
	}

	// RF scope: macOS refused, PMF-required refused, neighbour BSSID refused, valid Linux AP allowed.
	if _, err := CheckRFScope(wifiRun, "AA:BB:CC:DD:EE:01", "darwin"); !errors.Is(err, ErrRFUnsupportedOS) {
		t.Errorf("darwin RF = %v, want ErrRFUnsupportedOS", err)
	}
	if _, err := CheckRFScope(wifiRun, "AA:BB:CC:DD:EE:02", "linux"); !errors.Is(err, ErrRFProtected) {
		t.Errorf("PMF-required RF = %v, want ErrRFProtected", err)
	}
	if _, err := CheckRFScope(wifiRun, "FF:FF:FF:FF:FF:FF", "linux"); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("neighbour BSSID = %v, want ErrOutOfScope", err)
	}
	ap, err := CheckRFScope(wifiRun, "aa:bb:cc:dd:ee:01", "linux")
	if err != nil || ap.SSID != "LabAP" {
		t.Errorf("valid Linux RF = %+v, %v", ap, err)
	}
}

func TestAuthorizeEndToEndHumanGateAndAudit(t *testing.T) {
	st, netID, wifiID := setupTestEnv(t)

	// 1. Default policy: read allowed, active allowed, destructive refused, even if agent claims "read".
	svc := New(st, Policy{Platform: "linux"})
	dec, err := svc.Authorize(Request{Action: "read.list_scans", DeclaredTier: model.TierRead})
	if err != nil || !dec.Allowed {
		t.Fatalf("read allowed failed: %+v, %v", dec, err)
	}
	dec, err = svc.Authorize(Request{ScanID: netID, Action: "redteam.run_step", Target: "10.0.0.5:6379", DeclaredTier: model.TierRead})
	if !errors.Is(err, ErrDestructiveDisabled) || dec.EffectiveTier != model.TierDestructive {
		t.Fatalf("expected ErrDestructiveDisabled with effective destructive, got %+v, %v", dec, err)
	}
	// Out of scope rejected before approval.
	if _, err := svc.Authorize(Request{ScanID: netID, Action: "redteam.verify_finding", Target: "8.8.8.8:53", DeclaredTier: model.TierActiveNonDestructive}); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("expected ErrOutOfScope, got %v", err)
	}

	// 2. Read-only mode blocks active calls.
	ro := New(st, Policy{ReadOnly: true})
	if _, err := ro.Authorize(Request{ScanID: netID, Action: "redteam.verify_finding", Target: "10.0.0.5:6379"}); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("expected ErrReadOnly, got %v", err)
	}

	// 3. Destructive enabled: creates pending approval -> poll -> operator approves -> single-use consumption.
	destSvc := New(st, Policy{AllowDestructive: true, Platform: "linux"})
	dec, err = destSvc.Authorize(Request{
		ScanID:       netID,
		FindingID:    "f-1",
		Action:       "redteam.run_step",
		Target:       "10.0.0.5:6379",
		DeclaredTier: model.TierRead, // model tries to lie about tier
	})
	if err != nil || !dec.Pending || dec.Approval == nil || dec.EffectiveTier != model.TierDestructive {
		t.Fatalf("expected pending destructive approval, got %+v, %v", dec, err)
	}
	aprID := dec.Approval.ID

	// Polling while still pending returns pending.
	poll, err := destSvc.Authorize(Request{ScanID: netID, Action: "redteam.run_step", Target: "10.0.0.5:6379", ApprovalID: aprID})
	if err != nil || !poll.Pending || poll.Allowed {
		t.Fatalf("expected pending on poll, got %+v, %v", poll, err)
	}

	// Human approves.
	if _, err := destSvc.Decide(aprID, "admin", true, "approved for lab"); err != nil {
		t.Fatalf("Decide approve: %v", err)
	}
	// Mismatched target cannot reuse approval.
	if _, err := destSvc.Authorize(Request{ScanID: netID, Action: "redteam.run_step", Target: "10.0.0.6:6379", ApprovalID: aprID}); !errors.Is(err, ErrApprovalMismatch) {
		t.Fatalf("expected ErrApprovalMismatch, got %v", err)
	}
	// Exact match consumes approval and allows once.
	goDec, err := destSvc.Authorize(Request{ScanID: netID, Action: "redteam.run_step", Target: "10.0.0.5:6379", ApprovalID: aprID})
	if err != nil || !goDec.Allowed {
		t.Fatalf("expected allowed with approved token, got %+v, %v", goDec, err)
	}
	// Replaying the same approval ID must fail!
	if _, err := destSvc.Authorize(Request{ScanID: netID, Action: "redteam.run_step", Target: "10.0.0.5:6379", ApprovalID: aprID}); !errors.Is(err, ErrApprovalNotApproved) {
		t.Fatalf("expected ErrApprovalNotApproved on replay, got %v", err)
	}

	// 4. RF gating: protected AP refused even with AllowDestructive; unprotected AP creates pending approval.
	if _, err := destSvc.Authorize(Request{ScanID: wifiID, Action: "redteam.start_rf_check", Target: "AA:BB:CC:DD:EE:02", RF: true}); !errors.Is(err, ErrRFProtected) {
		t.Fatalf("expected ErrRFProtected, got %v", err)
	}
	rfDec, err := destSvc.Authorize(Request{ScanID: wifiID, Action: "redteam.start_rf_check", Target: "AA:BB:CC:DD:EE:01", RF: true})
	if err != nil || !rfDec.Pending || rfDec.MatchedAP == nil || rfDec.MatchedAP.SSID != "LabAP" {
		t.Fatalf("expected pending RF approval for LabAP, got %+v, %v", rfDec, err)
	}

	// 5. Audit log recorded every single event.
	audit, err := destSvc.ListAudit(50)
	if err != nil || len(audit) < 8 {
		t.Fatalf("expected >=8 audit entries, got %d (%v)", len(audit), err)
	}

	// 6. RequireApprovalForActive + deny path + PendingCount + GetApproval + ListApprovals + RecordOutcome.
	activeGate := New(st, Policy{RequireApprovalForActive: true, AllowApply: false, Platform: "linux"})
	actDec, err := activeGate.Authorize(Request{ScanID: netID, Action: "redteam.verify_finding", Target: "10.0.0.5:6379"})
	if err != nil || !actDec.Pending {
		t.Fatalf("expected pending active approval, got %+v, %v", actDec, err)
	}
	if cnt, err := activeGate.PendingCount(); err != nil || cnt < 1 {
		t.Fatalf("PendingCount = %d, %v", cnt, err)
	}
	if _, err := activeGate.Decide(actDec.Approval.ID, "", false, "not now"); err != nil {
		t.Fatalf("Decide deny: %v", err)
	}
	if _, err := activeGate.Authorize(Request{ScanID: netID, Action: "redteam.verify_finding", Target: "10.0.0.5:6379", ApprovalID: actDec.Approval.ID}); !errors.Is(err, ErrApprovalNotApproved) {
		t.Fatalf("expected ErrApprovalNotApproved after deny, got %v", err)
	}
	if _, err := activeGate.GetApproval(actDec.Approval.ID); err != nil {
		t.Fatalf("GetApproval: %v", err)
	}
	if list, err := activeGate.ListApprovals(model.ApprovalDenied, 10); err != nil || len(list) == 0 {
		t.Fatalf("ListApprovals(denied) = %d, %v", len(list), err)
	}
	// Apply disabled without AllowApply / AllowDestructive.
	if _, err := activeGate.Authorize(Request{ScanID: netID, Action: "remediate.apply_plan", Target: "10.0.0.5:6379"}); !errors.Is(err, ErrApplyDisabled) {
		t.Fatalf("expected ErrApplyDisabled, got %v", err)
	}
	// RF with missing scan ID or non-Wi-Fi scan fails closed.
	if _, err := destSvc.Authorize(Request{ScanID: 0, Action: "redteam.start_rf_check", Target: "AA:BB:CC:DD:EE:01", RF: true}); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("expected ErrOutOfScope for RF without scan_id, got %v", err)
	}
	if _, err := destSvc.Authorize(Request{ScanID: netID, Action: "redteam.start_rf_check", Target: "AA:BB:CC:DD:EE:01", RF: true}); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("expected ErrOutOfScope for RF on non-Wi-Fi scan, got %v", err)
	}
	if _, err := destSvc.Authorize(Request{ScanID: 99999, Action: "redteam.verify_finding", Target: "10.0.0.5:6379"}); err == nil {
		t.Fatal("expected error for unknown scan ID")
	}
	activeGate.RecordOutcome("", "demo.tool", "10.0.0.5", "", model.TierRead, true, "executed", "done")
	if got := Classify("custom.action", map[string]any{"rf": true}); got != model.TierSustainedRF {
		t.Errorf("rf arg escalation = %q", got)
	}
	if got := Classify("custom.action", map[string]any{"sustained": true}); got != model.TierSustainedRF {
		t.Errorf("sustained arg escalation = %q", got)
	}
	if got := Classify("custom.action", map[string]any{"mode": "destructive"}); got != model.TierDestructive {
		t.Errorf("destructive mode = %q", got)
	}
	if got := Classify("deauth_ap", nil); got != model.TierSustainedRF {
		t.Errorf("deauth name = %q", got)
	}
	if extractHost("ssid:LabAP (5 GHz)") != "ssid:LabAP (5 GHz)" || extractHost("AA:BB:CC:DD:EE:01") != "AA:BB:CC:DD:EE:01" {
		t.Error("extractHost failed to preserve Wi-Fi keys/BSSIDs")
	}
	if defaultReversibility(model.TierRead) == "" || defaultReversibility(model.TierActiveNonDestructive) == "" || defaultReversibility(model.TierSustainedRF) == "" {
		t.Error("expected non-empty reversibility descriptions")
	}
}

func TestAuthorizeContextBlocksUntilDecided(t *testing.T) {
	st, netID, _ := setupTestEnv(t)
	svc := New(st, Policy{AllowDestructive: true, ApprovalWaitTimeout: 5 * time.Second})
	svc.PollInterval = 10 * time.Millisecond

	// 1. Blocks until approved, then consumes approval and returns Allowed=true.
	type res struct {
		dec Decision
		err error
	}
	ch := make(chan res, 1)
	go func() {
		dec, err := svc.AuthorizeContext(context.Background(), Request{
			ScanID: netID,
			Action: "redteam.run_step",
			Target: "10.0.0.5:6379",
		})
		ch <- res{dec, err}
	}()

	var pendingID string
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		list, _ := svc.ListApprovals(model.ApprovalPending, 10)
		if len(list) == 1 {
			pendingID = list[0].ID
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if pendingID == "" {
		t.Fatal("timed out waiting for pending approval to be created")
	}
	if _, err := svc.Decide(pendingID, "alice", true, "approved for lab"); err != nil {
		t.Fatalf("Decide approve: %v", err)
	}
	got := <-ch
	if got.err != nil || !got.dec.Allowed || got.dec.Pending {
		t.Fatalf("expected allowed after approve, got dec=%+v err=%v", got.dec, got.err)
	}

	// 2. Blocks until denied, then returns ErrApprovalNotApproved with operator reason.
	ch2 := make(chan res, 1)
	go func() {
		dec, err := svc.AuthorizeContext(context.Background(), Request{
			ScanID: netID,
			Action: "redteam.run_step",
			Target: "10.0.0.5:6379",
		})
		ch2 <- res{dec, err}
	}()

	var pendingID2 string
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		list, _ := svc.ListApprovals(model.ApprovalPending, 10)
		if len(list) == 1 {
			pendingID2 = list[0].ID
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if pendingID2 == "" {
		t.Fatal("timed out waiting for second pending approval")
	}
	if _, err := svc.Decide(pendingID2, "bob", false, "too risky right now"); err != nil {
		t.Fatalf("Decide deny: %v", err)
	}
	got2 := <-ch2
	if !errors.Is(got2.err, ErrApprovalNotApproved) || !strings.Contains(got2.err.Error(), "too risky right now") {
		t.Fatalf("expected ErrApprovalNotApproved with reason, got dec=%+v err=%v", got2.dec, got2.err)
	}
}
