// Tests for verification techniques, plan submission, active check verdicts,
// gated destructive steps, and bounded RF lifecycle controls.

package redteam

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/nuqs-org/nuqs/internal/approve"
	"github.com/nuqs-org/nuqs/internal/check"
	"github.com/nuqs-org/nuqs/internal/engine"
	"github.com/nuqs-org/nuqs/internal/model"
	"github.com/nuqs-org/nuqs/internal/store"
)

type fakeCheck struct {
	info check.Info
	res  *check.Result
	err  error
}

func (f fakeCheck) Info() check.Info { return f.info }
func (f fakeCheck) Run(_ context.Context, _ check.Target) (*check.Result, error) {
	return f.res, f.err
}

type blockingRFExec struct {
	started chan struct{}
}

func (b blockingRFExec) Run(ctx context.Context, req RFExecution) (RFResult, error) {
	close(b.started)
	<-ctx.Done()
	return RFResult{
		StoppedEarly: errors.Is(ctx.Err(), context.Canceled),
		Summary:      "stopped on signal",
	}, nil
}

func setupRedteam(t *testing.T, policy approve.Policy, chks []check.Check) (*Service, *store.Store, int64, int64, string) {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	fid := model.FindingID("10.0.0.5", "redis-no-auth", 6379, "tcp")
	netRun := &store.Run{
		Name:     "Lab",
		Kind:     "quick",
		Targets:  []string{"10.0.0.0/24"},
		Status:   store.Completed,
		Started:  time.Now().UTC(),
		Finished: time.Now().UTC(),
		Report: &engine.Report{
			Targets: []string{"10.0.0.0/24"},
			Hosts: []model.Host{
				{Address: "10.0.0.5", Services: []model.Service{{Port: 6379, Protocol: "tcp", Name: "redis"}}},
			},
			Findings: []model.Finding{
				{
					ID:         fid,
					CheckID:    "redis-no-auth",
					Title:      "Redis without auth",
					Severity:   model.High,
					Confidence: model.Inferred,
					Host:       "10.0.0.5",
					Port:       6379,
					Protocol:   "tcp",
					Evidence:   "version match",
					Fix:        "Enable AUTH",
				},
			},
		},
	}
	if err := st.Save(netRun); err != nil {
		t.Fatalf("Save netRun: %v", err)
	}

	wifiRun := &store.Run{
		Name:     "Lab Wi-Fi",
		Kind:     "wifi",
		Targets:  []string{"LabAP", "WPA3AP"},
		Status:   store.Completed,
		Started:  time.Now().UTC(),
		Finished: time.Now().UTC(),
		Report: &engine.Report{
			Targets: []string{"LabAP", "WPA3AP"},
			AccessPoints: []model.AccessPoint{
				{SSID: "LabAP", BSSID: "AA:BB:CC:DD:EE:01", Channel: 6, Band: "2.4 GHz", Security: "WPA2 Personal", PMF: model.PMFNone},
				{SSID: "WPA3AP", BSSID: "AA:BB:CC:DD:EE:02", Channel: 36, Band: "5 GHz", Security: "WPA3 Personal", PMF: model.PMFRequired},
			},
		},
	}
	if err := st.Save(wifiRun); err != nil {
		t.Fatalf("Save wifiRun: %v", err)
	}

	ap := approve.New(st, policy)
	svc := New(st, ap, func() []check.Check { return chks })
	return svc, st, netRun.ID, wifiRun.ID, fid
}

func TestVerifyFindingOutcomesAndVerdicts(t *testing.T) {
	info := check.Info{ID: "redis-no-auth", Title: "Redis no auth", Description: "No auth", Severity: model.High, Fix: "Set password", Ports: []int{6379}}

	// 1. Confirmed finding via active check.
	svc, st, scanID, _, fid := setupRedteam(t, approve.Policy{Platform: "linux"}, []check.Check{
		fakeCheck{info: info, res: &check.Result{Evidence: "+PONG without AUTH"}},
	})
	if techs := svc.ListTechniques(); len(techs) != 1 || techs[0].ID != "check:redis-no-auth" {
		t.Fatalf("ListTechniques = %+v", techs)
	}
	out, err := svc.VerifyFinding(context.Background(), VerifyRequest{ScanID: scanID, FindingID: fid})
	if err != nil || out.Verdict == nil || out.Verdict.Verdict != model.VerdictConfirmed {
		t.Fatalf("VerifyFinding confirmed: %+v, %v", out, err)
	}
	rep, err := svc.BuildReport(scanID)
	if err != nil || len(rep.Attempts) != 1 || len(rep.Verdicts) != 1 || rep.Findings[0].Exploitability != model.VerdictConfirmed {
		t.Fatalf("BuildReport: %+v, %v", rep, err)
	}

	// 2. Blocked finding (network error downgrades severity with reason).
	svcBlocked, _, scanID2, _, fid2 := setupRedteam(t, approve.Policy{Platform: "linux"}, []check.Check{
		fakeCheck{info: info, err: errors.New("connection refused by firewall")},
	})
	out2, err := svcBlocked.VerifyFinding(context.Background(), VerifyRequest{ScanID: scanID2, FindingID: fid2})
	if err != nil || out2.Verdict.Verdict != model.VerdictBlocked || out2.Verdict.AdjustedSeverity != model.Medium {
		t.Fatalf("VerifyFinding blocked: %+v, %v", out2, err)
	}

	// 3. False positive (check passed cleanly -> Info).
	svcFP, _, scanID3, _, fid3 := setupRedteam(t, approve.Policy{Platform: "linux"}, []check.Check{
		fakeCheck{info: info, res: nil, err: nil},
	})
	out3, err := svcFP.VerifyFinding(context.Background(), VerifyRequest{ScanID: scanID3, FindingID: fid3})
	if err != nil || out3.Verdict.Verdict != model.VerdictFalsePositive || out3.Verdict.AdjustedSeverity != model.Info {
		t.Fatalf("VerifyFinding false_positive: %+v, %v", out3, err)
	}

	// 4. Explicit RecordVerdict with easier_than_cve escalates High -> Critical.
	v, err := svc.RecordVerdict(VerdictRequest{
		ScanID:        scanID,
		FindingID:     fid,
		Verdict:       model.VerdictConfirmed,
		Reason:        "Unauthenticated admin command works directly",
		Evidence:      "INFO returned full config",
		EasierThanCVE: true,
	})
	if err != nil || v.AdjustedSeverity != model.Critical {
		t.Fatalf("RecordVerdict escalation: %+v, %v", v, err)
	}
	_ = st
}

func TestPlanFirstAndGatedDestructiveStep(t *testing.T) {
	svc, _, scanID, _, fid := setupRedteam(t, approve.Policy{AllowDestructive: true, Platform: "linux"}, nil)

	// Without plan, RunGatedStep fails.
	if _, err := svc.RunGatedStep(context.Background(), StepRequest{ScanID: scanID, Action: "custom.probe", Target: "10.0.0.5:6379"}); !errors.Is(err, ErrPlanRequired) {
		t.Fatalf("expected ErrPlanRequired, got %v", err)
	}

	// Plan with out-of-scope step is rejected by Go.
	if _, err := svc.SubmitPlan(PlanRequest{
		ScanID:  scanID,
		Summary: "bad scope",
		Steps:   []PlannedStep{{Action: "custom.probe", Target: "8.8.8.8:53"}},
	}); !errors.Is(err, approve.ErrOutOfScope) {
		t.Fatalf("expected ErrOutOfScope on plan, got %v", err)
	}

	// Valid plan with destructive step queues a plan approval.
	planOut, err := svc.SubmitPlan(PlanRequest{
		ScanID:    scanID,
		FindingID: fid,
		Summary:   "Verify Redis config exposure",
		Steps:     []PlannedStep{{Action: "custom.probe", Target: "10.0.0.5:6379", DeclaredTier: model.TierRead}},
	})
	if err != nil || !planOut.Pending || planOut.HighestTier != model.TierDestructive {
		t.Fatalf("SubmitPlan: %+v, %v", planOut, err)
	}

	// Now run the gated step -> creates per-step pending approval.
	stepOut, err := svc.RunGatedStep(context.Background(), StepRequest{
		ScanID:    scanID,
		FindingID: fid,
		PlanID:    planOut.Attempt.ID,
		Action:    "custom.probe",
		Target:    "10.0.0.5:6379",
	})
	if err != nil || !stepOut.Pending || stepOut.Approval == nil {
		t.Fatalf("RunGatedStep pending: %+v, %v", stepOut, err)
	}

	// Operator approves the step.
	if _, err := svc.Approve.Decide(stepOut.Approval.ID, "alice", true, "approved in lab"); err != nil {
		t.Fatalf("Decide: %v", err)
	}
	done, err := svc.RunGatedStep(context.Background(), StepRequest{
		ScanID:     scanID,
		FindingID:  fid,
		PlanID:     planOut.Attempt.ID,
		Action:     "custom.probe",
		Target:     "10.0.0.5:6379",
		ApprovalID: stepOut.Approval.ID,
	})
	if err != nil || done.Attempt == nil || done.Attempt.Status != "completed" {
		t.Fatalf("RunGatedStep executed: %+v, %v", done, err)
	}
}

func TestRFLifecycleScopeAndStop(t *testing.T) {
	svc, _, _, wifiID, _ := setupRedteam(t, approve.Policy{AllowDestructive: true, Platform: "linux"}, nil)

	// Invalid duration rejected.
	if _, err := svc.StartRFCheck(context.Background(), RFRequest{ScanID: wifiID, BSSID: "AA:BB:CC:DD:EE:01", DurationSeconds: 120}); !errors.Is(err, ErrInvalidRFDuration) {
		t.Fatalf("expected ErrInvalidRFDuration, got %v", err)
	}
	// PMF-required AP refused.
	if _, err := svc.StartRFCheck(context.Background(), RFRequest{ScanID: wifiID, BSSID: "AA:BB:CC:DD:EE:02", DurationSeconds: 10}); !errors.Is(err, approve.ErrRFProtected) {
		t.Fatalf("expected ErrRFProtected, got %v", err)
	}
	// Unprotected AP in saved scan creates pending approval.
	rfPend, err := svc.StartRFCheck(context.Background(), RFRequest{ScanID: wifiID, BSSID: "AA:BB:CC:DD:EE:01", DurationSeconds: 10})
	if err != nil || !rfPend.Pending || rfPend.Approval == nil {
		t.Fatalf("StartRFCheck pending: %+v, %v", rfPend, err)
	}
	if _, err := svc.Approve.Decide(rfPend.Approval.ID, "alice", true, "lab AP"); err != nil {
		t.Fatalf("Decide RF: %v", err)
	}
	rfDone, err := svc.StartRFCheck(context.Background(), RFRequest{
		ScanID:          wifiID,
		BSSID:           "AA:BB:CC:DD:EE:01",
		DurationSeconds: 10,
		ApprovalID:      rfPend.Approval.ID,
	})
	if err != nil || rfDone.Attempt == nil || rfDone.Attempt.Status != "completed" {
		t.Fatalf("StartRFCheck completed: %+v, %v", rfDone, err)
	}

	// Test immediate StopRFCheck on an active run.
	started := make(chan struct{})
	svc.RFExec = blockingRFExec{started: started}
	rfPend2, err := svc.StartRFCheck(context.Background(), RFRequest{ScanID: wifiID, BSSID: "AA:BB:CC:DD:EE:01", DurationSeconds: 30})
	if err != nil {
		t.Fatalf("StartRFCheck 2 pending: %v", err)
	}
	_, _ = svc.Approve.Decide(rfPend2.Approval.ID, "alice", true, "stop test")

	resCh := make(chan RFOutcome, 1)
	go func() {
		out, _ := svc.StartRFCheck(context.Background(), RFRequest{
			ScanID:          wifiID,
			BSSID:           "AA:BB:CC:DD:EE:01",
			DurationSeconds: 30,
			ApprovalID:      rfPend2.Approval.ID,
		})
		resCh <- out
	}()
	<-started
	svc.mu.Lock()
	var activeID string
	for id := range svc.activeRF {
		activeID = id
	}
	svc.mu.Unlock()
	if err := svc.StopRFCheck(activeID, "alice"); err != nil {
		t.Fatalf("StopRFCheck: %v", err)
	}
	stoppedOut := <-resCh
	if stoppedOut.Attempt == nil || stoppedOut.Attempt.Status != "stopped" {
		t.Fatalf("expected stopped RF attempt, got %+v", stoppedOut)
	}
	if err := svc.StopRFCheck("nonexistent", "alice"); !errors.Is(err, ErrRFRunNotActive) {
		t.Fatalf("expected ErrRFRunNotActive, got %v", err)
	}
}

func TestRedteamEdgeCases(t *testing.T) {
	svc, _, scanID, wifiID, fid := setupRedteam(t, approve.Policy{AllowDestructive: true, Platform: "linux"}, nil)

	// Validation errors on SubmitPlan.
	if _, err := svc.SubmitPlan(PlanRequest{}); err == nil {
		t.Error("expected error for missing scan_id")
	}
	if _, err := svc.SubmitPlan(PlanRequest{ScanID: scanID}); err == nil {
		t.Error("expected error for empty steps")
	}
	if _, err := svc.SubmitPlan(PlanRequest{ScanID: scanID, Steps: []PlannedStep{{Action: ""}}}); err == nil {
		t.Error("expected error for empty step action")
	}
	// RF plan step against unprotected AP succeeds and queues plan approval.
	rfPlan, err := svc.SubmitPlan(PlanRequest{
		ScanID:  wifiID,
		Summary: "RF plan",
		Steps:   []PlannedStep{{Action: "redteam.start_rf_check", Target: "AA:BB:CC:DD:EE:01", RF: true}},
	})
	if err != nil || !rfPlan.Pending {
		t.Fatalf("SubmitPlan RF: %+v, %v", rfPlan, err)
	}
	// Missing technique on VerifyFinding.
	if _, err := svc.VerifyFinding(context.Background(), VerifyRequest{ScanID: scanID, FindingID: fid}); !errors.Is(err, ErrTechniqueNotFound) {
		t.Fatalf("expected ErrTechniqueNotFound, got %v", err)
	}
	if _, err := svc.VerifyFinding(context.Background(), VerifyRequest{ScanID: scanID, FindingID: "missing"}); !errors.Is(err, ErrFindingNotFound) {
		t.Fatalf("expected ErrFindingNotFound, got %v", err)
	}
	// RecordVerdict validation & verdict kinds.
	if _, err := svc.RecordVerdict(VerdictRequest{ScanID: scanID, FindingID: fid, Verdict: "bogus", Reason: "x"}); err == nil {
		t.Error("expected error for invalid verdict")
	}
	if _, err := svc.RecordVerdict(VerdictRequest{ScanID: scanID, FindingID: fid, Verdict: model.VerdictExposed}); err == nil {
		t.Error("expected error for missing reason")
	}
	for _, vk := range []model.VerdictKind{model.VerdictExposed, model.VerdictInconclusive, model.VerdictBlocked, model.VerdictFalsePositive} {
		if _, err := svc.RecordVerdict(VerdictRequest{ScanID: scanID, FindingID: fid, Verdict: vk, Reason: "tested " + string(vk)}); err != nil {
			t.Fatalf("RecordVerdict(%s): %v", vk, err)
		}
	}
	// Finding target formatting for IPv6 and portless findings.
	if got := findingTarget(model.Finding{Host: "::1", Port: 80}); got != "[::1]:80" {
		t.Errorf("IPv6 target = %q", got)
	}
	if got := findingTarget(model.Finding{Host: "10.0.0.5"}); got != "10.0.0.5" {
		t.Errorf("portless target = %q", got)
	}
}
