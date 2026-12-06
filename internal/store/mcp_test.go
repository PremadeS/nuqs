// Tests for MCP approvals, append-only audit log enforcement, attempts,
// verdicts, and remediation persistence.

package store

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nuqs-org/nuqs/internal/engine"
	"github.com/nuqs-org/nuqs/internal/model"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func saveSampleRun(t *testing.T, st *Store) int64 {
	t.Helper()
	r := &Run{
		Name:     "Lab scan",
		Kind:     "quick",
		Targets:  []string{"127.0.0.1"},
		Status:   Completed,
		Started:  time.Now().UTC().Add(-time.Minute),
		Finished: time.Now().UTC(),
		Report: &engine.Report{
			Targets:  []string{"127.0.0.1"},
			Started:  time.Now().UTC().Add(-time.Minute),
			Finished: time.Now().UTC(),
			Hosts: []model.Host{
				{
					Address: "127.0.0.1",
					Services: []model.Service{
						{Port: 6379, Protocol: "tcp", Name: "redis"},
					},
				},
			},
			Findings: []model.Finding{
				{
					ID:         model.FindingID("127.0.0.1", "redis-no-auth", 6379, "tcp"),
					CheckID:    "redis-no-auth",
					Title:      "Redis without authentication",
					Severity:   model.High,
					Confidence: model.Inferred,
					Host:       "127.0.0.1",
					Port:       6379,
					Protocol:   "tcp",
					Evidence:   "version match",
					Fix:        "Require password",
				},
			},
		},
	}
	if err := st.Save(r); err != nil {
		t.Fatalf("Save run: %v", err)
	}
	return r.ID
}

func TestApprovalsLifecycle(t *testing.T) {
	st := openTestStore(t)
	ap := model.Approval{
		ID:             "apr-1",
		ScanID:         1,
		FindingID:      "f-1",
		Action:         "redteam.run_step",
		Target:         "127.0.0.1:6379",
		Args:           `{"step":"probe"}`,
		DeclaredTier:   model.TierRead,
		ClassifiedTier: model.TierDestructive,
		EffectiveTier:  model.TierDestructive,
		Reversibility:  "non-reversible",
		Status:         model.ApprovalPending,
		RequestedBy:    "agent",
	}
	if err := st.CreateApproval(ap); err != nil {
		t.Fatalf("CreateApproval: %v", err)
	}
	got, err := st.GetApproval("apr-1")
	if err != nil {
		t.Fatalf("GetApproval: %v", err)
	}
	if got.EffectiveTier != model.TierDestructive || got.Status != model.ApprovalPending {
		t.Fatalf("unexpected approval: %+v", got)
	}
	n, err := st.PendingApprovalCount()
	if err != nil || n != 1 {
		t.Fatalf("PendingApprovalCount = %d, %v; want 1", n, err)
	}

	list, err := st.ListApprovals(model.ApprovalPending, 10)
	if err != nil || len(list) != 1 {
		t.Fatalf("ListApprovals(pending) = %d, %v", len(list), err)
	}
	all, err := st.ListApprovals("", 0)
	if err != nil || len(all) != 1 {
		t.Fatalf("ListApprovals(all) = %d, %v", len(all), err)
	}

	decided, err := st.DecideApproval("apr-1", model.ApprovalApproved, "alice", "ok in lab", time.Now().UTC())
	if err != nil {
		t.Fatalf("DecideApproval: %v", err)
	}
	if decided.Status != model.ApprovalApproved || decided.DecidedBy != "alice" {
		t.Fatalf("unexpected decided approval: %+v", decided)
	}
	// Second decision must fail.
	if _, err := st.DecideApproval("apr-1", model.ApprovalDenied, "bob", "too late", time.Now().UTC()); err == nil {
		t.Fatal("expected error deciding non-pending approval")
	}
	// Consume single-use token.
	if err := st.MarkApprovalExecuted("apr-1"); err != nil {
		t.Fatalf("MarkApprovalExecuted: %v", err)
	}
	if err := st.MarkApprovalExecuted("apr-1"); err == nil {
		t.Fatal("expected error re-consuming executed approval")
	}
	if _, err := st.GetApproval("missing"); !errors.Is(err, ErrApprovalNotFound) {
		t.Fatalf("expected ErrApprovalNotFound, got %v", err)
	}
	if _, err := st.DecideApproval("missing", model.ApprovalApproved, "alice", "", time.Now()); !errors.Is(err, ErrApprovalNotFound) {
		t.Fatalf("expected ErrApprovalNotFound on decide, got %v", err)
	}
	if _, err := st.DecideApproval("apr-1", model.ApprovalPending, "alice", "", time.Now()); err == nil {
		t.Fatal("expected error for invalid decision status")
	}
}

func TestAuditLogAppendOnly(t *testing.T) {
	st := openTestStore(t)
	e := &model.AuditEntry{
		Actor:         "mcp-agent",
		Tool:          "redteam.verify_finding",
		Target:        "127.0.0.1:6379",
		Args:          `{"scan_id":1}`,
		DeclaredTier:  model.TierActiveNonDestructive,
		EffectiveTier: model.TierActiveNonDestructive,
		ScopeOK:       true,
		Outcome:       "allowed",
		Detail:        "in scope",
	}
	if err := st.AppendAudit(e); err != nil {
		t.Fatalf("AppendAudit: %v", err)
	}
	if e.ID == 0 {
		t.Fatal("expected non-zero audit ID")
	}

	entries, err := st.ListAudit(10)
	if err != nil || len(entries) != 1 {
		t.Fatalf("ListAudit: %d, %v", len(entries), err)
	}
	if entries[0].Tool != "redteam.verify_finding" || !entries[0].ScopeOK {
		t.Fatalf("unexpected audit entry: %+v", entries[0])
	}

	// SQLite triggers must block UPDATE and DELETE on audit_log.
	if _, err := st.db.Exec(`UPDATE audit_log SET outcome = 'tampered' WHERE id = ?`, e.ID); err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Fatalf("expected append-only trigger error on UPDATE, got %v", err)
	}
	if _, err := st.db.Exec(`DELETE FROM audit_log WHERE id = ?`, e.ID); err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Fatalf("expected append-only trigger error on DELETE, got %v", err)
	}
}

func TestAttemptsVerdictsAndRemediations(t *testing.T) {
	st := openTestStore(t)
	runID := saveSampleRun(t, st)
	fid := model.FindingID("127.0.0.1", "redis-no-auth", 6379, "tcp")

	att := model.Attempt{
		ID:        "att-1",
		ScanID:    runID,
		FindingID: fid,
		Kind:      "verify",
		Technique: "check:redis-no-auth",
		Target:    "127.0.0.1:6379",
		Status:    "completed",
		Summary:   "Redis answered PING without authentication",
		Steps: []model.Step{
			{
				Action:     "check:redis-no-auth",
				Target:     "127.0.0.1:6379",
				Tier:       model.TierActiveNonDestructive,
				Payload:    "PING",
				Response:   "+PONG",
				Outcome:    "confirmed",
				Confidence: model.Confirmed,
				Evidence: []model.Evidence{
					{Kind: "check_result", Label: "redis", Content: "+PONG", CapturedAt: time.Now().UTC()},
				},
				StartedAt:  time.Now().UTC(),
				FinishedAt: time.Now().UTC(),
			},
		},
	}
	if err := st.SaveAttempt(att); err != nil {
		t.Fatalf("SaveAttempt: %v", err)
	}
	gotAtt, err := st.GetAttempt("att-1")
	if err != nil {
		t.Fatalf("GetAttempt: %v", err)
	}
	if len(gotAtt.Steps) != 1 || len(gotAtt.Steps[0].Evidence) != 1 {
		t.Fatalf("unexpected steps/evidence: %+v", gotAtt.Steps)
	}
	atts, err := st.ListAttempts(runID)
	if err != nil || len(atts) != 1 {
		t.Fatalf("ListAttempts: %d, %v", len(atts), err)
	}
	if _, err := st.GetAttempt("nope"); !errors.Is(err, ErrAttemptNotFound) {
		t.Fatalf("expected ErrAttemptNotFound, got %v", err)
	}

	v := &model.Verdict{
		ScanID:           runID,
		FindingID:        fid,
		AttemptID:        "att-1",
		Verdict:          model.VerdictConfirmed,
		Reason:           "Answered PING without AUTH",
		Confidence:       model.Confirmed,
		OriginalSeverity: model.High,
		AdjustedSeverity: model.Critical,
		EvidenceSummary:  "+PONG",
	}
	if err := st.SaveVerdict(v); err != nil {
		t.Fatalf("SaveVerdict: %v", err)
	}
	verdicts, err := st.ListVerdicts(runID)
	if err != nil || len(verdicts) != 1 || verdicts[0].AdjustedSeverity != model.Critical {
		t.Fatalf("ListVerdicts: %+v, %v", verdicts, err)
	}

	// Verify finding row was updated in place.
	loaded, err := st.Run(runID)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	f := loaded.Report.Findings[0]
	if f.Exploitability != model.VerdictConfirmed || f.Confidence != model.Confirmed || f.Severity != model.Critical {
		t.Fatalf("finding not updated by verdict: %+v", f)
	}

	// Remediation plan round-trip.
	rem := model.RemediationPlan{
		ID:        "rem-1",
		ScanID:    runID,
		FindingID: fid,
		Title:     "Enable Redis requirepass",
		Target:    "127.0.0.1:6379",
		Actions: []model.RemediationAction{
			{Kind: "config", Description: "Set requirepass in redis.conf", Reversible: true, Rollback: "Remove requirepass line"},
		},
		RollbackNotes: "Restore previous /etc/redis/redis.conf and reload.",
		Status:        "proposed",
	}
	if err := st.SaveRemediation(rem); err != nil {
		t.Fatalf("SaveRemediation: %v", err)
	}
	rem.Status = "verified"
	rem.Verified = true
	rem.VerifyDetail = "check passed"
	if err := st.SaveRemediation(rem); err != nil {
		t.Fatalf("SaveRemediation update: %v", err)
	}
	gotRem, err := st.GetRemediation("rem-1")
	if err != nil || !gotRem.Verified || len(gotRem.Actions) != 1 {
		t.Fatalf("GetRemediation: %+v, %v", gotRem, err)
	}
	rems, err := st.ListRemediations(runID)
	if err != nil || len(rems) != 1 {
		t.Fatalf("ListRemediations: %d, %v", len(rems), err)
	}
	if _, err := st.GetRemediation("missing"); !errors.Is(err, ErrRemediationNotFound) {
		t.Fatalf("expected ErrRemediationNotFound, got %v", err)
	}
}
