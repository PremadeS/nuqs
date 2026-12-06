// Tests for defensive remediation planning, human-gated apply, rollback notes,
// and verify-after re-checking.

package remediate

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

type toggleCheck struct {
	info       check.Info
	vulnerable bool
}

func (c *toggleCheck) Info() check.Info { return c.info }
func (c *toggleCheck) Run(_ context.Context, _ check.Target) (*check.Result, error) {
	if c.vulnerable {
		return &check.Result{Evidence: "anonymous access still works"}, nil
	}
	return nil, nil
}

func setupRemediate(t *testing.T, policy approve.Policy, chk check.Check) (*Service, int64, string) {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	fid := model.FindingID("10.0.0.5", "ftp-anon", 21, "tcp")
	run := &store.Run{
		Name:     "Lab",
		Kind:     "quick",
		Targets:  []string{"10.0.0.0/24"},
		Status:   store.Completed,
		Started:  time.Now().UTC(),
		Finished: time.Now().UTC(),
		Report: &engine.Report{
			Targets: []string{"10.0.0.0/24"},
			Hosts:   []model.Host{{Address: "10.0.0.5", Services: []model.Service{{Port: 21, Protocol: "tcp", Name: "ftp"}}}},
			Findings: []model.Finding{
				{
					ID:          fid,
					CheckID:     "ftp-anon",
					Title:       "Anonymous FTP enabled",
					Severity:    model.Medium,
					Confidence:  model.Confirmed,
					Host:        "10.0.0.5",
					Port:        21,
					Protocol:    "tcp",
					Evidence:    "230 Login successful",
					Fix:         "Disable anonymous FTP logins in vsftpd.conf",
					Remediation: "Disable anonymous FTP",
				},
			},
		},
	}
	if err := st.Save(run); err != nil {
		t.Fatalf("Save: %v", err)
	}
	ap := approve.New(st, policy)
	svc := New(st, ap, func() []check.Check {
		if chk == nil {
			return nil
		}
		return []check.Check{chk}
	})
	return svc, run.ID, fid
}

func TestRemediationProposeApplyAndVerify(t *testing.T) {
	chk := &toggleCheck{
		info:       check.Info{ID: "ftp-anon", Title: "Anonymous FTP", Description: "Anon FTP", Severity: model.Medium, Fix: "Disable anon FTP", Ports: []int{21}},
		vulnerable: true,
	}

	// Apply refused when AllowApply / AllowDestructive are false.
	svcClosed, scanIDClosed, fidClosed := setupRemediate(t, approve.Policy{}, chk)
	pClosed, err := svcClosed.ProposePlan(ProposeRequest{ScanID: scanIDClosed, FindingID: fidClosed})
	if err != nil {
		t.Fatalf("ProposePlan: %v", err)
	}
	if _, err := svcClosed.ApplyPlan(context.Background(), ApplyRequest{PlanID: pClosed.ID}); !errors.Is(err, approve.ErrApplyDisabled) {
		t.Fatalf("expected ErrApplyDisabled, got %v", err)
	}

	// With AllowApply: propose by FixGroup -> pending approval -> approve -> apply -> verify fails while still vuln -> fix -> verify passes!
	svc, scanID, _ := setupRemediate(t, approve.Policy{AllowApply: true}, chk)
	plan, err := svc.ProposePlan(ProposeRequest{ScanID: scanID, FixGroup: "Disable anonymous FTP"})
	if err != nil {
		t.Fatalf("ProposePlan by fix group: %v", err)
	}
	if plan.RollbackNotes == "" || len(plan.Actions) == 0 || plan.Actions[0].Kind != "disable_service" {
		t.Fatalf("unexpected plan: %+v", plan)
	}

	// Apply requires human approval.
	pend, err := svc.ApplyPlan(context.Background(), ApplyRequest{PlanID: plan.ID})
	if err != nil || !pend.Pending || pend.Approval == nil {
		t.Fatalf("ApplyPlan pending: %+v, %v", pend, err)
	}
	if _, err := svc.Approve.Decide(pend.Approval.ID, "admin", true, "approved fix"); err != nil {
		t.Fatalf("Decide: %v", err)
	}
	applied, err := svc.ApplyPlan(context.Background(), ApplyRequest{PlanID: plan.ID, ApprovalID: pend.Approval.ID})
	if err != nil || applied.Plan.Status != "applied" || applied.Attempt == nil {
		t.Fatalf("ApplyPlan executed: %+v, %v", applied, err)
	}

	// Verify while still vulnerable -> verify_failed.
	vf1, err := svc.VerifyFix(context.Background(), VerifyRequest{PlanID: plan.ID})
	if err != nil || vf1.Plan.Verified || vf1.Plan.Status != "verify_failed" {
		t.Fatalf("VerifyFix before fix: %+v, %v", vf1, err)
	}

	// Simulate fix applied -> verify succeeds!
	chk.vulnerable = false
	vf2, err := svc.VerifyFix(context.Background(), VerifyRequest{PlanID: plan.ID})
	if err != nil || !vf2.Plan.Verified || vf2.Plan.Status != "verified" {
		t.Fatalf("VerifyFix after fix: %+v, %v", vf2, err)
	}

	plans, err := svc.ListPlans(scanID)
	if err != nil || len(plans) != 1 || !plans[0].Verified {
		t.Fatalf("ListPlans: %+v, %v", plans, err)
	}
	got, err := svc.GetPlan(plan.ID)
	if err != nil || got.ID != plan.ID {
		t.Fatalf("GetPlan: %+v, %v", got, err)
	}

	// Edge cases: validation errors, unreachable check treated as mitigated, no built-in check, action inference.
	if _, err := svc.ProposePlan(ProposeRequest{}); err == nil {
		t.Error("expected error for missing scan_id")
	}
	if _, err := svc.ProposePlan(ProposeRequest{ScanID: scanID}); err == nil {
		t.Error("expected error for missing finding_id/fix_group")
	}
	if _, err := svc.ProposePlan(ProposeRequest{ScanID: scanID, FindingID: "missing"}); !errors.Is(err, ErrTargetNotFound) {
		t.Errorf("expected ErrTargetNotFound, got %v", err)
	}
	if _, err := svc.ApplyPlan(context.Background(), ApplyRequest{}); err == nil {
		t.Error("expected error for empty plan_id")
	}
	svcNoCheck, scanIDNC, fidNC := setupRemediate(t, approve.Policy{AllowApply: true}, nil)
	pNC, err := svcNoCheck.ProposePlan(ProposeRequest{ScanID: scanIDNC, FindingID: fidNC})
	if err != nil {
		t.Fatalf("ProposePlan no check: %v", err)
	}
	if _, err := svcNoCheck.VerifyFix(context.Background(), VerifyRequest{PlanID: pNC.ID}); !errors.Is(err, ErrNoVerifiable) {
		t.Fatalf("expected ErrNoVerifiable, got %v", err)
	}
	if got := inferActions([]model.Finding{{Fix: "Upgrade OpenSSH to 9.8", Host: "10.0.0.5"}}); got[0].Kind != "patch" {
		t.Errorf("expected patch action, got %+v", got)
	}
	if got := inferActions([]model.Finding{{Fix: "Restrict port with firewall rule", Host: "10.0.0.5"}}); got[0].Kind != "firewall" {
		t.Errorf("expected firewall action, got %+v", got)
	}
	if got := inferActions([]model.Finding{{Fix: "Enable requirepass", Host: "10.0.0.5"}}); got[0].Kind != "config" {
		t.Errorf("expected config action, got %+v", got)
	}
	if got := findingTarget(model.Finding{Host: "::1", Port: 21}); got != "[::1]:21" {
		t.Errorf("IPv6 target = %q", got)
	}
	if got := findingTarget(model.Finding{Host: "10.0.0.5"}); got != "10.0.0.5" {
		t.Errorf("portless target = %q", got)
	}
}
