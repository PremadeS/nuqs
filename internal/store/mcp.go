// Persistence for MCP approvals, append-only audit log, verification attempts,
// step evidence, verdicts, and defensive remediation plans.

package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/nuqs-org/nuqs/internal/model"
)

// ErrApprovalNotFound is returned when an approval ID does not exist.
var ErrApprovalNotFound = errors.New("approval not found")

// ErrAttemptNotFound is returned when an attempt ID does not exist.
var ErrAttemptNotFound = errors.New("attempt not found")

// ErrRemediationNotFound is returned when a remediation plan ID does not exist.
var ErrRemediationNotFound = errors.New("remediation plan not found")

// CreateApproval stores a new human-in-the-loop approval record.
func (s *Store) CreateApproval(a model.Approval) error {
	if a.CreatedAt.IsZero() {
		a.CreatedAt = time.Now().UTC()
	}
	_, err := s.db.Exec(`INSERT INTO approvals
		(id, scan_id, finding_id, plan_id, action, target, args, declared_tier, classified_tier, effective_tier, reversibility, status, requested_by, decided_by, reason, created_at, decided_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		a.ID, a.ScanID, a.FindingID, a.PlanID, a.Action, a.Target, orEmpty(a.Args, "{}"),
		string(a.DeclaredTier), string(a.ClassifiedTier), string(a.EffectiveTier),
		a.Reversibility, string(a.Status), a.RequestedBy, a.DecidedBy, a.Reason,
		unix(a.CreatedAt), unix(a.DecidedAt))
	if err != nil {
		return fmt.Errorf("create approval: %w", err)
	}
	return nil
}

// GetApproval loads one approval by ID.
func (s *Store) GetApproval(id string) (model.Approval, error) {
	row := s.db.QueryRow(`SELECT id, scan_id, finding_id, plan_id, action, target, args,
		declared_tier, classified_tier, effective_tier, reversibility, status,
		requested_by, decided_by, reason, created_at, decided_at
		FROM approvals WHERE id = ?`, id)
	a, err := scanApproval(row)
	if errors.Is(err, sql.ErrNoRows) {
		return model.Approval{}, ErrApprovalNotFound
	}
	if err != nil {
		return model.Approval{}, fmt.Errorf("get approval %s: %w", id, err)
	}
	return a, nil
}

// ListApprovals returns approvals newest first. Pass empty status for all,
// and limit <= 0 for no limit.
func (s *Store) ListApprovals(status model.ApprovalStatus, limit int) ([]model.Approval, error) {
	if limit <= 0 {
		limit = -1
	}
	var (
		rows *sql.Rows
		err  error
	)
	if status == "" {
		rows, err = s.db.Query(`SELECT id, scan_id, finding_id, plan_id, action, target, args,
			declared_tier, classified_tier, effective_tier, reversibility, status,
			requested_by, decided_by, reason, created_at, decided_at
			FROM approvals ORDER BY created_at DESC LIMIT ?`, limit)
	} else {
		rows, err = s.db.Query(`SELECT id, scan_id, finding_id, plan_id, action, target, args,
			declared_tier, classified_tier, effective_tier, reversibility, status,
			requested_by, decided_by, reason, created_at, decided_at
			FROM approvals WHERE status = ? ORDER BY created_at DESC LIMIT ?`, string(status), limit)
	}
	if err != nil {
		return nil, fmt.Errorf("list approvals: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []model.Approval
	for rows.Next() {
		a, err := scanApproval(rows)
		if err != nil {
			return nil, fmt.Errorf("list approvals: %w", err)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// DecideApproval transitions a pending approval to approved or denied.
// It returns ErrApprovalNotFound if the ID doesn't exist, or an error if the
// approval is no longer pending.
func (s *Store) DecideApproval(id string, status model.ApprovalStatus, decidedBy, reason string, at time.Time) (model.Approval, error) {
	if status != model.ApprovalApproved && status != model.ApprovalDenied && status != model.ApprovalExpired {
		return model.Approval{}, fmt.Errorf("invalid decision status %q", status)
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}
	tx, err := s.db.Begin()
	if err != nil {
		return model.Approval{}, fmt.Errorf("decide approval %s: %w", id, err)
	}
	defer func() { _ = tx.Rollback() }()

	var cur string
	err = tx.QueryRow(`SELECT status FROM approvals WHERE id = ?`, id).Scan(&cur)
	if errors.Is(err, sql.ErrNoRows) {
		return model.Approval{}, ErrApprovalNotFound
	}
	if err != nil {
		return model.Approval{}, fmt.Errorf("decide approval %s: %w", id, err)
	}
	if model.ApprovalStatus(cur) != model.ApprovalPending {
		return model.Approval{}, fmt.Errorf("approval %s is already %s", id, cur)
	}
	if _, err := tx.Exec(`UPDATE approvals SET status = ?, decided_by = ?, reason = ?, decided_at = ? WHERE id = ?`,
		string(status), decidedBy, reason, unix(at), id); err != nil {
		return model.Approval{}, fmt.Errorf("decide approval %s: %w", id, err)
	}
	if err := tx.Commit(); err != nil {
		return model.Approval{}, fmt.Errorf("decide approval %s: %w", id, err)
	}
	return s.GetApproval(id)
}

// MarkApprovalExecuted atomically consumes an approved token so a single
// approval cannot be replayed for repeated executions.
func (s *Store) MarkApprovalExecuted(id string) error {
	res, err := s.db.Exec(`UPDATE approvals SET status = ? WHERE id = ? AND status = ?`,
		string(model.ApprovalExecuted), id, string(model.ApprovalApproved))
	if err != nil {
		return fmt.Errorf("consume approval %s: %w", id, err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("approval %s is not in approved state", id)
	}
	return nil
}

// PendingApprovalCount returns how many approvals are currently awaiting a human decision.
func (s *Store) PendingApprovalCount() (int, error) {
	var n int
	if err := s.db.QueryRow(`SELECT count(*) FROM approvals WHERE status = ?`, string(model.ApprovalPending)).Scan(&n); err != nil {
		return 0, fmt.Errorf("count pending approvals: %w", err)
	}
	return n, nil
}

type scanner interface {
	Scan(dest ...any) error
}

func scanApproval(sc scanner) (model.Approval, error) {
	var a model.Approval
	var declared, classified, effective, status string
	var created, decided int64
	if err := sc.Scan(&a.ID, &a.ScanID, &a.FindingID, &a.PlanID, &a.Action, &a.Target, &a.Args,
		&declared, &classified, &effective, &a.Reversibility, &status,
		&a.RequestedBy, &a.DecidedBy, &a.Reason, &created, &decided); err != nil {
		return model.Approval{}, err
	}
	a.DeclaredTier = model.ActionTier(declared)
	a.ClassifiedTier = model.ActionTier(classified)
	a.EffectiveTier = model.ActionTier(effective)
	a.Status = model.ApprovalStatus(status)
	a.CreatedAt = fromUnix(created)
	a.DecidedAt = fromUnix(decided)
	return a, nil
}

// AppendAudit writes one immutable entry to audit_log and sets its ID.
// There is intentionally no Update or Delete method; SQLite triggers also
// reject modifications to audit_log.
func (s *Store) AppendAudit(e *model.AuditEntry) error {
	if e.Timestamp.IsZero() {
		e.Timestamp = time.Now().UTC()
	}
	res, err := s.db.Exec(`INSERT INTO audit_log
		(timestamp, actor, tool, target, args, declared_tier, effective_tier, approval_id, scope_ok, outcome, detail)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		unix(e.Timestamp), e.Actor, e.Tool, e.Target, e.Args,
		string(e.DeclaredTier), string(e.EffectiveTier), e.ApprovalID, e.ScopeOK, e.Outcome, e.Detail)
	if err != nil {
		return fmt.Errorf("append audit log: %w", err)
	}
	e.ID, err = res.LastInsertId()
	return err
}

// ListAudit returns the most recent audit entries first. limit <= 0 returns all.
func (s *Store) ListAudit(limit int) ([]model.AuditEntry, error) {
	if limit <= 0 {
		limit = -1
	}
	rows, err := s.db.Query(`SELECT id, timestamp, actor, tool, target, args, declared_tier, effective_tier, approval_id, scope_ok, outcome, detail
		FROM audit_log ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("list audit log: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []model.AuditEntry
	for rows.Next() {
		var e model.AuditEntry
		var ts int64
		var declared, effective string
		if err := rows.Scan(&e.ID, &ts, &e.Actor, &e.Tool, &e.Target, &e.Args, &declared, &effective, &e.ApprovalID, &e.ScopeOK, &e.Outcome, &e.Detail); err != nil {
			return nil, fmt.Errorf("list audit log: %w", err)
		}
		e.Timestamp = fromUnix(ts)
		e.DeclaredTier = model.ActionTier(declared)
		e.EffectiveTier = model.ActionTier(effective)
		out = append(out, e)
	}
	return out, rows.Err()
}

// SaveAttempt inserts or replaces an attempt and all of its steps in one transaction.
func (s *Store) SaveAttempt(a model.Attempt) error {
	if a.CreatedAt.IsZero() {
		a.CreatedAt = time.Now().UTC()
	}
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("save attempt: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.Exec(`INSERT INTO attempts
		(id, scan_id, finding_id, plan_id, kind, technique, target, status, summary, approval_id, created_at, finished_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			status = excluded.status,
			summary = excluded.summary,
			approval_id = excluded.approval_id,
			finished_at = excluded.finished_at`,
		a.ID, a.ScanID, a.FindingID, a.PlanID, a.Kind, a.Technique, a.Target, a.Status, a.Summary, a.ApprovalID, unix(a.CreatedAt), unix(a.FinishedAt)); err != nil {
		return fmt.Errorf("save attempt %s: %w", a.ID, err)
	}
	if _, err := tx.Exec(`DELETE FROM attempt_steps WHERE attempt_id = ?`, a.ID); err != nil {
		return fmt.Errorf("save attempt steps %s: %w", a.ID, err)
	}
	for i, st := range a.Steps {
		seq := st.Seq
		if seq == 0 {
			seq = i + 1
		}
		evJSON, err := json.Marshal(st.Evidence)
		if err != nil {
			return fmt.Errorf("marshal evidence: %w", err)
		}
		if len(st.Evidence) == 0 {
			evJSON = []byte("[]")
		}
		if _, err := tx.Exec(`INSERT INTO attempt_steps
			(attempt_id, seq, action, target, tier, payload, response, outcome, confidence, approval_id, evidence_json, started_at, finished_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			a.ID, seq, st.Action, st.Target, string(st.Tier), st.Payload, st.Response, st.Outcome, string(st.Confidence), st.ApprovalID, string(evJSON), unix(st.StartedAt), unix(st.FinishedAt)); err != nil {
			return fmt.Errorf("save attempt step %s/%d: %w", a.ID, seq, err)
		}
	}
	return tx.Commit()
}

// GetAttempt loads one attempt and its ordered steps.
func (s *Store) GetAttempt(id string) (model.Attempt, error) {
	var a model.Attempt
	var created, finished int64
	err := s.db.QueryRow(`SELECT id, scan_id, finding_id, plan_id, kind, technique, target, status, summary, approval_id, created_at, finished_at
		FROM attempts WHERE id = ?`, id).
		Scan(&a.ID, &a.ScanID, &a.FindingID, &a.PlanID, &a.Kind, &a.Technique, &a.Target, &a.Status, &a.Summary, &a.ApprovalID, &created, &finished)
	if errors.Is(err, sql.ErrNoRows) {
		return model.Attempt{}, ErrAttemptNotFound
	}
	if err != nil {
		return model.Attempt{}, fmt.Errorf("get attempt %s: %w", id, err)
	}
	a.CreatedAt = fromUnix(created)
	a.FinishedAt = fromUnix(finished)
	steps, err := s.loadAttemptSteps(a.ID)
	if err != nil {
		return model.Attempt{}, err
	}
	a.Steps = steps
	return a, nil
}

// ListAttempts returns all attempts for a scan, newest first, with their steps.
func (s *Store) ListAttempts(scanID int64) ([]model.Attempt, error) {
	rows, err := s.db.Query(`SELECT id, scan_id, finding_id, plan_id, kind, technique, target, status, summary, approval_id, created_at, finished_at
		FROM attempts WHERE scan_id = ? ORDER BY created_at DESC`, scanID)
	if err != nil {
		return nil, fmt.Errorf("list attempts: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []model.Attempt
	for rows.Next() {
		var a model.Attempt
		var created, finished int64
		if err := rows.Scan(&a.ID, &a.ScanID, &a.FindingID, &a.PlanID, &a.Kind, &a.Technique, &a.Target, &a.Status, &a.Summary, &a.ApprovalID, &created, &finished); err != nil {
			return nil, fmt.Errorf("list attempts: %w", err)
		}
		a.CreatedAt = fromUnix(created)
		a.FinishedAt = fromUnix(finished)
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		steps, err := s.loadAttemptSteps(out[i].ID)
		if err != nil {
			return nil, err
		}
		out[i].Steps = steps
	}
	return out, nil
}

func (s *Store) loadAttemptSteps(attemptID string) ([]model.Step, error) {
	rows, err := s.db.Query(`SELECT id, attempt_id, seq, action, target, tier, payload, response, outcome, confidence, approval_id, evidence_json, started_at, finished_at
		FROM attempt_steps WHERE attempt_id = ? ORDER BY seq ASC, id ASC`, attemptID)
	if err != nil {
		return nil, fmt.Errorf("load steps for %s: %w", attemptID, err)
	}
	defer func() { _ = rows.Close() }()
	var out []model.Step
	for rows.Next() {
		var st model.Step
		var tier, conf, evJSON string
		var started, finished int64
		if err := rows.Scan(&st.ID, &st.AttemptID, &st.Seq, &st.Action, &st.Target, &tier, &st.Payload, &st.Response, &st.Outcome, &conf, &st.ApprovalID, &evJSON, &started, &finished); err != nil {
			return nil, fmt.Errorf("load steps for %s: %w", attemptID, err)
		}
		st.Tier = model.ActionTier(tier)
		st.Confidence = model.Confidence(conf)
		st.StartedAt = fromUnix(started)
		st.FinishedAt = fromUnix(finished)
		if evJSON != "" && evJSON != "[]" {
			if err := json.Unmarshal([]byte(evJSON), &st.Evidence); err != nil {
				return nil, fmt.Errorf("decode evidence for step %d: %w", st.ID, err)
			}
		}
		out = append(out, st)
	}
	return out, rows.Err()
}

// SaveVerdict stores a verdict and updates the matching finding's exploitability,
// reason, confidence, and severity inside a single transaction.
func (s *Store) SaveVerdict(v *model.Verdict) error {
	if v.RecordedAt.IsZero() {
		v.RecordedAt = time.Now().UTC()
	}
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("save verdict: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.Exec(`INSERT INTO verdicts
		(scan_id, finding_id, attempt_id, verdict, reason, confidence, original_severity, adjusted_severity, evidence_summary, recorded_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		v.ScanID, v.FindingID, v.AttemptID, string(v.Verdict), v.Reason, string(v.Confidence),
		int(v.OriginalSeverity), int(v.AdjustedSeverity), v.EvidenceSummary, unix(v.RecordedAt))
	if err != nil {
		return fmt.Errorf("save verdict: %w", err)
	}
	v.ID, err = res.LastInsertId()
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE findings SET exploitability = ?, exploitability_reason = ?, confidence = ?, severity = ?
		WHERE run_id = ? AND finding_id = ?`,
		string(v.Verdict), v.Reason, string(v.Confidence), int(v.AdjustedSeverity), v.ScanID, v.FindingID); err != nil {
		return fmt.Errorf("update finding exploitability: %w", err)
	}
	return tx.Commit()
}

// ListVerdicts returns all recorded verdicts for a scan, newest first.
func (s *Store) ListVerdicts(scanID int64) ([]model.Verdict, error) {
	rows, err := s.db.Query(`SELECT id, scan_id, finding_id, attempt_id, verdict, reason, confidence, original_severity, adjusted_severity, evidence_summary, recorded_at
		FROM verdicts WHERE scan_id = ? ORDER BY recorded_at DESC, id DESC`, scanID)
	if err != nil {
		return nil, fmt.Errorf("list verdicts: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []model.Verdict
	for rows.Next() {
		var v model.Verdict
		var vk, conf string
		var orig, adj int
		var rec int64
		if err := rows.Scan(&v.ID, &v.ScanID, &v.FindingID, &v.AttemptID, &vk, &v.Reason, &conf, &orig, &adj, &v.EvidenceSummary, &rec); err != nil {
			return nil, fmt.Errorf("list verdicts: %w", err)
		}
		v.Verdict = model.VerdictKind(vk)
		v.Confidence = model.Confidence(conf)
		v.OriginalSeverity = model.Severity(orig)
		v.AdjustedSeverity = model.Severity(adj)
		v.RecordedAt = fromUnix(rec)
		out = append(out, v)
	}
	return out, rows.Err()
}

// SaveRemediation inserts or updates a defensive remediation plan.
func (s *Store) SaveRemediation(p model.RemediationPlan) error {
	now := time.Now().UTC()
	if p.CreatedAt.IsZero() {
		p.CreatedAt = now
	}
	if p.UpdatedAt.IsZero() {
		p.UpdatedAt = now
	}
	actionsJSON, err := json.Marshal(p.Actions)
	if err != nil {
		return fmt.Errorf("marshal remediation actions: %w", err)
	}
	if len(p.Actions) == 0 {
		actionsJSON = []byte("[]")
	}
	_, err = s.db.Exec(`INSERT INTO remediations
		(id, scan_id, finding_id, fix_group, title, target, actions_json, rollback_notes, status, approval_id, verified, verify_detail, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			status = excluded.status,
			approval_id = excluded.approval_id,
			verified = excluded.verified,
			verify_detail = excluded.verify_detail,
			rollback_notes = excluded.rollback_notes,
			actions_json = excluded.actions_json,
			updated_at = excluded.updated_at`,
		p.ID, p.ScanID, p.FindingID, p.FixGroup, p.Title, p.Target, string(actionsJSON), p.RollbackNotes,
		p.Status, p.ApprovalID, p.Verified, p.VerifyDetail, unix(p.CreatedAt), unix(p.UpdatedAt))
	if err != nil {
		return fmt.Errorf("save remediation %s: %w", p.ID, err)
	}
	return nil
}

// GetRemediation loads one remediation plan by ID.
func (s *Store) GetRemediation(id string) (model.RemediationPlan, error) {
	row := s.db.QueryRow(`SELECT id, scan_id, finding_id, fix_group, title, target, actions_json, rollback_notes, status, approval_id, verified, verify_detail, created_at, updated_at
		FROM remediations WHERE id = ?`, id)
	p, err := scanRemediation(row)
	if errors.Is(err, sql.ErrNoRows) {
		return model.RemediationPlan{}, ErrRemediationNotFound
	}
	if err != nil {
		return model.RemediationPlan{}, fmt.Errorf("get remediation %s: %w", id, err)
	}
	return p, nil
}

// ListRemediations returns remediation plans for a scan, newest first.
func (s *Store) ListRemediations(scanID int64) ([]model.RemediationPlan, error) {
	rows, err := s.db.Query(`SELECT id, scan_id, finding_id, fix_group, title, target, actions_json, rollback_notes, status, approval_id, verified, verify_detail, created_at, updated_at
		FROM remediations WHERE scan_id = ? ORDER BY created_at DESC`, scanID)
	if err != nil {
		return nil, fmt.Errorf("list remediations: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []model.RemediationPlan
	for rows.Next() {
		p, err := scanRemediation(rows)
		if err != nil {
			return nil, fmt.Errorf("list remediations: %w", err)
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func scanRemediation(sc scanner) (model.RemediationPlan, error) {
	var p model.RemediationPlan
	var actionsJSON string
	var created, updated int64
	if err := sc.Scan(&p.ID, &p.ScanID, &p.FindingID, &p.FixGroup, &p.Title, &p.Target, &actionsJSON, &p.RollbackNotes,
		&p.Status, &p.ApprovalID, &p.Verified, &p.VerifyDetail, &created, &updated); err != nil {
		return model.RemediationPlan{}, err
	}
	p.CreatedAt = fromUnix(created)
	p.UpdatedAt = fromUnix(updated)
	if actionsJSON != "" && actionsJSON != "[]" {
		if err := json.Unmarshal([]byte(actionsJSON), &p.Actions); err != nil {
			return model.RemediationPlan{}, fmt.Errorf("decode remediation actions: %w", err)
		}
	}
	return p, nil
}
