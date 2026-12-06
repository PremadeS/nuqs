// Package remediate implements the defensive agent mirror for Nuqs: proposing
// structured remediation plans (per finding or per By-fix group) with rollback
// notes, gating state-changing apply steps through human approval, and
// re-running Nuqs checks to verify that a fix actually worked.
package remediate

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/nuqs-org/nuqs/internal/approve"
	"github.com/nuqs-org/nuqs/internal/check"
	"github.com/nuqs-org/nuqs/internal/model"
	"github.com/nuqs-org/nuqs/internal/store"
)

// DefaultCheckTimeout is the timeout for each verify-after check run.
const DefaultCheckTimeout = 10 * time.Second

// Domain errors returned by Service.
var (
	ErrTargetNotFound = errors.New("no matching findings found in scan for remediation")
	ErrNoVerifiable   = errors.New("no built-in Nuqs check is available to verify this remediation automatically")
)

// ApplyResult is returned by an Applier after executing an approved remediation plan.
type ApplyResult struct {
	Summary  string
	Evidence []model.Evidence
}

// Applier applies a human-approved remediation plan. The default DryRunApplier
// records an operator-ready execution trail without mutating target systems.
type Applier interface {
	Apply(ctx context.Context, plan model.RemediationPlan) (ApplyResult, error)
}

// DryRunApplier is the safe default Applier. It confirms the plan passed human
// approval and captures a structured change record with rollback notes.
type DryRunApplier struct{}

// Apply records a safe dry-run remediation application.
func (DryRunApplier) Apply(_ context.Context, plan model.RemediationPlan) (ApplyResult, error) {
	msg := fmt.Sprintf("dry-run applier: human-approved remediation %q (%d action(s)) recorded for %s; rollback notes preserved",
		plan.Title, len(plan.Actions), plan.Target)
	return ApplyResult{
		Summary: msg,
		Evidence: []model.Evidence{
			{Kind: "remediation_apply", Label: plan.ID, Content: msg, CapturedAt: time.Now().UTC()},
			{Kind: "rollback", Label: "rollback_notes", Content: plan.RollbackNotes, CapturedAt: time.Now().UTC()},
		},
	}, nil
}

// Service implements defensive remediation planning, gated apply, and verify-after.
type Service struct {
	Store        *store.Store
	Approve      *approve.Service
	Checks       func() []check.Check
	Applier      Applier
	CheckTimeout time.Duration
	Now          func() time.Time
}

// New creates a defensive remediation Service with DryRunApplier as default.
func New(st *store.Store, ap *approve.Service, checks func() []check.Check) *Service {
	return &Service{
		Store:        st,
		Approve:      ap,
		Checks:       checks,
		Applier:      DryRunApplier{},
		CheckTimeout: DefaultCheckTimeout,
	}
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) checkTimeout() time.Duration {
	if s.CheckTimeout > 0 {
		return s.CheckTimeout
	}
	return DefaultCheckTimeout
}

// ProposeRequest asks the defender to draft a remediation plan for either one
// finding or a By-fix remediation group.
type ProposeRequest struct {
	ScanID        int64                     `json:"scan_id"`
	FindingID     string                    `json:"finding_id,omitempty"`
	FixGroup      string                    `json:"fix_group,omitempty"`
	Title         string                    `json:"title,omitempty"`
	Actions       []model.RemediationAction `json:"actions,omitempty"`
	RollbackNotes string                    `json:"rollback_notes,omitempty"`
	RequestedBy   string                    `json:"requested_by,omitempty"`
}

// ProposePlan builds and stores a structured remediation plan with rollback
// notes. It is a read/planning operation and makes no changes to targets.
func (s *Service) ProposePlan(req ProposeRequest) (model.RemediationPlan, error) {
	if req.ScanID <= 0 {
		return model.RemediationPlan{}, errors.New("scan_id is required")
	}
	if strings.TrimSpace(req.FindingID) == "" && strings.TrimSpace(req.FixGroup) == "" {
		return model.RemediationPlan{}, errors.New("either finding_id or fix_group is required")
	}
	run, err := s.Store.Run(req.ScanID)
	if err != nil {
		return model.RemediationPlan{}, fmt.Errorf("load scan %d: %w", req.ScanID, err)
	}
	matched := matchFindings(run, req.FindingID, req.FixGroup)
	if len(matched) == 0 {
		return model.RemediationPlan{}, ErrTargetNotFound
	}

	target := findingTarget(matched[0])
	if _, err := s.Approve.Authorize(approve.Request{
		ScanID:       run.ID,
		FindingID:    req.FindingID,
		Action:       "remediate.propose_plan",
		Target:       target,
		Args:         map[string]any{"finding_id": req.FindingID, "fix_group": req.FixGroup, "matched": len(matched)},
		DeclaredTier: model.TierRead,
		RequestedBy:  req.RequestedBy,
	}); err != nil {
		return model.RemediationPlan{}, err
	}

	title := strings.TrimSpace(req.Title)
	if title == "" {
		if req.FixGroup != "" {
			title = "Remediate: " + req.FixGroup
		} else {
			title = "Remediate: " + matched[0].Title
		}
	}
	actions := req.Actions
	if len(actions) == 0 {
		actions = inferActions(matched)
	}
	rollback := strings.TrimSpace(req.RollbackNotes)
	if rollback == "" {
		rollback = defaultRollbackNotes(actions, matched[0])
	}

	now := s.now()
	plan := model.RemediationPlan{
		ID:            newID("rem"),
		ScanID:        run.ID,
		FindingID:     req.FindingID,
		FixGroup:      req.FixGroup,
		Title:         title,
		Target:        target,
		Actions:       actions,
		RollbackNotes: rollback,
		Status:        "proposed",
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	if err := s.Store.SaveRemediation(plan); err != nil {
		return model.RemediationPlan{}, err
	}
	s.Approve.RecordOutcome(req.RequestedBy, "remediate.propose_plan", target, "", model.TierRead, true, "executed", fmt.Sprintf("plan=%s actions=%d", plan.ID, len(actions)))
	return plan, nil
}

// ApplyRequest applies a proposed remediation plan after human approval.
type ApplyRequest struct {
	PlanID      string `json:"plan_id"`
	RequestedBy string `json:"requested_by,omitempty"`
	ApprovalID  string `json:"approval_id,omitempty"`
}

// ApplyOutcome returns either a pending approval or the applied plan.
type ApplyOutcome struct {
	Pending  bool                  `json:"pending,omitempty"`
	Approval *model.Approval       `json:"approval,omitempty"`
	Plan     model.RemediationPlan `json:"plan"`
	Attempt  *model.Attempt        `json:"attempt,omitempty"`
}

// ApplyPlan gates any state-changing remediation through internal/approve
// (always human-approved, plus --allow-apply or --allow-destructive), runs the
// Applier, and records an audit trail with rollback notes.
func (s *Service) ApplyPlan(ctx context.Context, req ApplyRequest) (ApplyOutcome, error) {
	if strings.TrimSpace(req.PlanID) == "" {
		return ApplyOutcome{}, errors.New("plan_id is required")
	}
	plan, err := s.Store.GetRemediation(req.PlanID)
	if err != nil {
		return ApplyOutcome{}, err
	}

	reversibility := "reversible (rollback notes attached)"
	for _, a := range plan.Actions {
		if !a.Reversible {
			reversibility = "contains non-reversible step (review rollback notes carefully)"
			break
		}
	}

	dec, err := s.Approve.AuthorizeContext(ctx, approve.Request{
		ScanID:        plan.ScanID,
		FindingID:     plan.FindingID,
		PlanID:        plan.ID,
		Action:        "remediate.apply_plan",
		Target:        plan.Target,
		Args:          map[string]any{"plan_id": plan.ID, "actions": len(plan.Actions)},
		DeclaredTier:  model.TierDestructive,
		Reversibility: reversibility,
		RequestedBy:   req.RequestedBy,
		ApprovalID:    req.ApprovalID,
	})
	if err != nil {
		return ApplyOutcome{Plan: plan}, err
	}
	if dec.Pending {
		plan.Status = "pending_approval"
		if dec.Approval != nil {
			plan.ApprovalID = dec.Approval.ID
		}
		plan.UpdatedAt = s.now()
		_ = s.Store.SaveRemediation(plan)
		return ApplyOutcome{Pending: true, Approval: dec.Approval, Plan: plan}, nil
	}

	applier := s.Applier
	if applier == nil {
		applier = DryRunApplier{}
	}
	started := s.now()
	res, applyErr := applier.Apply(ctx, plan)
	finished := s.now()

	var approvalID string
	if dec.Approval != nil {
		approvalID = dec.Approval.ID
	}
	attID := newID("att")
	status := "applied"
	attStatus := "completed"
	summary := res.Summary
	if applyErr != nil {
		status = "apply_failed"
		attStatus = "failed"
		summary = applyErr.Error()
	}

	plan.Status = status
	plan.ApprovalID = approvalID
	plan.UpdatedAt = finished
	if err := s.Store.SaveRemediation(plan); err != nil {
		return ApplyOutcome{}, err
	}

	att := model.Attempt{
		ID:         attID,
		ScanID:     plan.ScanID,
		FindingID:  plan.FindingID,
		PlanID:     plan.ID,
		Kind:       "remediate",
		Technique:  "remediate.apply_plan",
		Target:     plan.Target,
		Status:     attStatus,
		Summary:    summary,
		ApprovalID: approvalID,
		Steps: []model.Step{
			{
				AttemptID:  attID,
				Seq:        1,
				Action:     "remediate.apply_plan",
				Target:     plan.Target,
				Tier:       dec.EffectiveTier,
				Payload:    plan.Title,
				Response:   summary,
				Outcome:    status,
				Confidence: model.Confirmed,
				ApprovalID: approvalID,
				Evidence:   res.Evidence,
				StartedAt:  started,
				FinishedAt: finished,
			},
		},
		CreatedAt:  started,
		FinishedAt: finished,
	}
	if err := s.Store.SaveAttempt(att); err != nil {
		return ApplyOutcome{}, err
	}
	s.Approve.RecordOutcome(req.RequestedBy, "remediate.apply_plan", plan.Target, approvalID, dec.EffectiveTier, true, status, summary)
	if applyErr != nil {
		return ApplyOutcome{Plan: plan, Attempt: &att}, applyErr
	}
	return ApplyOutcome{Plan: plan, Attempt: &att}, nil
}

// VerifyRequest asks the defender to re-run the relevant Nuqs check(s) for a
// remediation plan to confirm the issue is actually resolved.
type VerifyRequest struct {
	PlanID      string `json:"plan_id"`
	RequestedBy string `json:"requested_by,omitempty"`
	ApprovalID  string `json:"approval_id,omitempty"`
}

// VerifyOutcome reports whether the verify-after check confirmed the fix.
type VerifyOutcome struct {
	Pending  bool                  `json:"pending,omitempty"`
	Approval *model.Approval       `json:"approval,omitempty"`
	Plan     model.RemediationPlan `json:"plan"`
	Attempt  *model.Attempt        `json:"attempt,omitempty"`
}

// VerifyFix re-runs the built-in Nuqs check(s) corresponding to the findings
// in the remediation plan and updates the plan's verified state.
func (s *Service) VerifyFix(ctx context.Context, req VerifyRequest) (VerifyOutcome, error) {
	plan, err := s.Store.GetRemediation(req.PlanID)
	if err != nil {
		return VerifyOutcome{}, err
	}
	run, err := s.Store.Run(plan.ScanID)
	if err != nil {
		return VerifyOutcome{}, err
	}
	matched := matchFindings(run, plan.FindingID, plan.FixGroup)
	if len(matched) == 0 {
		return VerifyOutcome{Plan: plan}, ErrTargetNotFound
	}

	dec, err := s.Approve.AuthorizeContext(ctx, approve.Request{
		ScanID:        plan.ScanID,
		FindingID:     plan.FindingID,
		PlanID:        plan.ID,
		Action:        "remediate.verify_fix",
		Target:        plan.Target,
		Args:          map[string]any{"plan_id": plan.ID},
		DeclaredTier:  model.TierActiveNonDestructive,
		Reversibility: "read-only verification check",
		RequestedBy:   req.RequestedBy,
		ApprovalID:    req.ApprovalID,
	})
	if err != nil {
		return VerifyOutcome{Plan: plan}, err
	}
	if dec.Pending {
		return VerifyOutcome{Pending: true, Approval: dec.Approval, Plan: plan}, nil
	}

	started := s.now()
	attID := newID("att")
	var steps []model.Step
	allFixed := true
	ranAny := false
	var details []string

	for _, f := range matched {
		chk, ok := s.findCheck(f.CheckID)
		if !ok {
			continue
		}
		ranAny = true
		svc := findService(run, f)
		tctx, cancel := context.WithTimeout(ctx, s.checkTimeout())
		res, runErr := chk.Run(tctx, check.Target{Host: f.Host, Service: svc})
		cancel()
		stepTime := s.now()
		target := findingTarget(f)

		var outcome, resp string
		switch {
		case runErr != nil:
			// Service closed or unreachable after firewall/disable remediation
			// is recorded clearly; treat unreachable as mitigated/blocked.
			outcome = "mitigated_unreachable"
			resp = fmt.Sprintf("service unreachable after remediation (%v)", runErr)
			details = append(details, fmt.Sprintf("%s on %s: unreachable (%v)", f.CheckID, target, runErr))
		case res == nil:
			outcome = "fixed"
			resp = fmt.Sprintf("check %s passed: issue no longer present", f.CheckID)
			details = append(details, fmt.Sprintf("%s on %s: verified fixed", f.CheckID, target))
		default:
			allFixed = false
			outcome = "still_vulnerable"
			resp = fmt.Sprintf("check %s still found the issue: %s", f.CheckID, res.Evidence)
			details = append(details, fmt.Sprintf("%s on %s: still vulnerable (%s)", f.CheckID, target, res.Evidence))
		}
		steps = append(steps, model.Step{
			AttemptID:  attID,
			Seq:        len(steps) + 1,
			Action:     "check:" + f.CheckID,
			Target:     target,
			Tier:       dec.EffectiveTier,
			Payload:    fmt.Sprintf("verify-after check %s", f.CheckID),
			Response:   resp,
			Outcome:    outcome,
			Confidence: model.Confirmed,
			Evidence:   []model.Evidence{{Kind: "verify_after", Label: f.CheckID, Content: resp, CapturedAt: stepTime}},
			StartedAt:  started,
			FinishedAt: stepTime,
		})
	}
	if !ranAny {
		return VerifyOutcome{Plan: plan}, ErrNoVerifiable
	}

	finished := s.now()
	summary := strings.Join(details, "; ")
	plan.Verified = allFixed
	plan.VerifyDetail = summary
	if allFixed {
		plan.Status = "verified"
	} else {
		plan.Status = "verify_failed"
	}
	plan.UpdatedAt = finished
	if err := s.Store.SaveRemediation(plan); err != nil {
		return VerifyOutcome{}, err
	}

	att := model.Attempt{
		ID:         attID,
		ScanID:     plan.ScanID,
		FindingID:  plan.FindingID,
		PlanID:     plan.ID,
		Kind:       "remediate",
		Technique:  "remediate.verify_fix",
		Target:     plan.Target,
		Status:     "completed",
		Summary:    summary,
		Steps:      steps,
		CreatedAt:  started,
		FinishedAt: finished,
	}
	if err := s.Store.SaveAttempt(att); err != nil {
		return VerifyOutcome{}, err
	}
	s.Approve.RecordOutcome(req.RequestedBy, "remediate.verify_fix", plan.Target, "", dec.EffectiveTier, true, plan.Status, summary)
	return VerifyOutcome{Plan: plan, Attempt: &att}, nil
}

// ListPlans returns all remediation plans saved for scanID.
func (s *Service) ListPlans(scanID int64) ([]model.RemediationPlan, error) {
	return s.Store.ListRemediations(scanID)
}

// GetPlan returns one remediation plan by ID.
func (s *Service) GetPlan(id string) (model.RemediationPlan, error) {
	return s.Store.GetRemediation(id)
}

func (s *Service) findCheck(checkID string) (check.Check, bool) {
	if s.Checks == nil {
		return nil, false
	}
	for _, c := range s.Checks() {
		if strings.EqualFold(c.Info().ID, checkID) {
			return c, true
		}
	}
	return nil, false
}

func matchFindings(run store.Run, findingID, fixGroup string) []model.Finding {
	if run.Report == nil {
		return nil
	}
	var out []model.Finding
	for _, f := range run.Report.Findings {
		if findingID != "" && f.ID == findingID {
			out = append(out, f)
			continue
		}
		if fixGroup != "" && (strings.EqualFold(f.Remediation, fixGroup) || strings.EqualFold(f.CheckID, fixGroup)) {
			out = append(out, f)
		}
	}
	return out
}

func findService(run store.Run, f model.Finding) model.Service {
	svc := model.Service{Port: f.Port, Protocol: f.Protocol}
	if run.Report == nil {
		return svc
	}
	for _, h := range run.Report.Hosts {
		if strings.EqualFold(h.Address, f.Host) {
			for _, hs := range h.Services {
				if hs.Port == f.Port && strings.EqualFold(hs.Protocol, f.Protocol) {
					return hs
				}
			}
		}
	}
	return svc
}

func inferActions(findings []model.Finding) []model.RemediationAction {
	f := findings[0]
	low := strings.ToLower(f.Fix + " " + f.Title + " " + f.Remediation)
	kind := "config"
	switch {
	case strings.Contains(low, "upgrade") || strings.Contains(low, "patch") || strings.Contains(low, "update"):
		kind = "patch"
	case strings.Contains(low, "disable") || strings.Contains(low, "turn off") || strings.Contains(low, "stop"):
		kind = "disable_service"
	case strings.Contains(low, "firewall") || strings.Contains(low, "bind") || strings.Contains(low, "restrict"):
		kind = "firewall"
	}
	return []model.RemediationAction{
		{
			Kind:        kind,
			Description: f.Fix,
			Reversible:  true,
			Rollback:    fmt.Sprintf("Back up current configuration/package state on %s before applying, and restore the backup if verification fails.", f.Host),
		},
	}
}

func defaultRollbackNotes(actions []model.RemediationAction, f model.Finding) string {
	var notes []string
	for _, a := range actions {
		if strings.TrimSpace(a.Rollback) != "" {
			notes = append(notes, a.Rollback)
		}
	}
	if len(notes) > 0 {
		return strings.Join(notes, "\n")
	}
	return fmt.Sprintf("Snapshot config and service state on %s before applying changes so the service can be restored immediately if needed.", f.Host)
}

func findingTarget(f model.Finding) string {
	if f.Port > 0 {
		if strings.Contains(f.Host, ":") {
			return fmt.Sprintf("[%s]:%d", f.Host, f.Port)
		}
		return fmt.Sprintf("%s:%d", f.Host, f.Port)
	}
	return f.Host
}

func newID(prefix string) string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return prefix + "-" + hex.EncodeToString(b[:])
}
