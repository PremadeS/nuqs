// Package redteam orchestrates offensive verification: turning version-match
// findings into evidence-backed verdicts, wrapping Nuqs's built-in checks as
// non-destructive verification tools, enforcing plan-first review, and managing
// human-gated higher-tier steps and bounded RF lifecycle controls.
//
// Safety invariant: every active, destructive, or RF operation passes through
// internal/approve before running. Default executors for destructive and RF
// tiers run in safe dry-run mode (no arbitrary command execution or raw 802.11
// frame injection).
package redteam

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nuqs-org/nuqs/internal/approve"
	"github.com/nuqs-org/nuqs/internal/check"
	"github.com/nuqs-org/nuqs/internal/model"
	"github.com/nuqs-org/nuqs/internal/store"
	"github.com/nuqs-org/nuqs/internal/webscan"
)

// Default timeouts and caps for verification runs.
const (
	DefaultCheckTimeout = 10 * time.Second
	DefaultMaxRFSeconds = 60
)

// Domain errors returned by Service.
var (
	ErrFindingNotFound   = errors.New("finding not found in scan")
	ErrTechniqueNotFound = errors.New("verification technique not found")
	ErrPlanRequired      = errors.New("plan_id is required; submit a verification plan before running gated steps")
	ErrInvalidRFDuration = errors.New("RF check duration must be between 1 and 60 seconds")
	ErrRFRunNotActive    = errors.New("no active RF run with that ID")
)

// Technique describes one built-in non-destructive verification check exposed
// to MCP clients.
type Technique struct {
	ID            string           `json:"id"`
	CheckID       string           `json:"check_id"`
	Title         string           `json:"title"`
	Description   string           `json:"description"`
	Severity      model.Severity   `json:"severity"`
	Tier          model.ActionTier `json:"tier"`
	Ports         []int            `json:"ports,omitempty"`
	Services      []string         `json:"services,omitempty"`
	Reversibility string           `json:"reversibility"`
}

// StepExecution is passed to StepExecutor after Go has verified scope,
// policy flags, plan review, and single-use human approval.
type StepExecution struct {
	ScanID    int64
	FindingID string
	PlanID    string
	Action    string
	Target    string
	Payload   string
	Tier      model.ActionTier
}

// StepResult is returned by a StepExecutor.
type StepResult struct {
	Response   string
	Outcome    string
	Confidence model.Confidence
	Evidence   []model.Evidence
}

// StepExecutor runs an approved higher-tier verification step.
// The default DryRunStepExecutor records a safe simulation without executing
// destructive payloads or arbitrary commands.
type StepExecutor interface {
	Execute(ctx context.Context, req StepExecution) (StepResult, error)
}

// DryRunStepExecutor is the safe default StepExecutor. It validates that a
// step passed all Go gates and records structured dry-run evidence without
// sending destructive payloads.
type DryRunStepExecutor struct{}

// Execute logs a safe dry-run record for an approved gated step.
func (DryRunStepExecutor) Execute(_ context.Context, req StepExecution) (StepResult, error) {
	msg := fmt.Sprintf("dry-run executor: human-approved step %q for %s passed all Go safety gates (no destructive payload sent)", req.Action, req.Target)
	return StepResult{
		Response:   msg,
		Outcome:    "dry_run_completed",
		Confidence: model.Inferred,
		Evidence: []model.Evidence{
			{
				Kind:       "dry_run",
				Label:      req.Action,
				Content:    msg,
				CapturedAt: time.Now().UTC(),
			},
		},
	}, nil
}

// RFExecution is passed to RFExecutor after Go has verified Linux OS, saved
// Wi-Fi scan BSSID scope, non-PMF-required AP, --allow-destructive, human
// approval, and bounded duration.
type RFExecution struct {
	ScanID      int64
	AccessPoint model.AccessPoint
	Duration    time.Duration
	// Client is the MAC of one client to deauth. Empty is a broadcast that
	// knocks off every client on the AP.
	Client string
}

// RFResult summarizes a bounded RF verification run.
type RFResult struct {
	StoppedEarly bool
	Elapsed      time.Duration
	Summary      string
	Evidence     []model.Evidence
}

// RFExecutor runs a bounded RF verification after all Go gates succeed.
// The default DryRunRFExecutor honors duration and stop signals without
// transmitting raw 802.11 management frames.
type RFExecutor interface {
	Run(ctx context.Context, req RFExecution) (RFResult, error)
}

// DryRunRFExecutor safely exercises the RF time-limit and stop-signal
// lifecycle without transmitting wireless frames.
type DryRunRFExecutor struct{}

// Run simulates a bounded RF check and stops immediately if ctx is cancelled.
func (DryRunRFExecutor) Run(ctx context.Context, req RFExecution) (RFResult, error) {
	start := time.Now()
	// Cap dry-run wait so tests and interactive runs finish promptly unless cancelled.
	wait := req.Duration
	if wait > 20*time.Millisecond {
		wait = 20 * time.Millisecond
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()

	stopped := false
	select {
	case <-ctx.Done():
		stopped = errors.Is(ctx.Err(), context.Canceled)
	case <-timer.C:
	}
	elapsed := time.Since(start)
	summary := fmt.Sprintf("dry-run RF lifecycle for BSSID %s (%s, PMF=%s): bounded to %s, stopped_early=%v (no 802.11 frames transmitted)",
		req.AccessPoint.BSSID, req.AccessPoint.SSID, req.AccessPoint.PMF, req.Duration, stopped)
	return RFResult{
		StoppedEarly: stopped,
		Elapsed:      elapsed,
		Summary:      summary,
		Evidence: []model.Evidence{
			{
				Kind:       "rf_dry_run",
				Label:      req.AccessPoint.BSSID,
				Content:    summary,
				CapturedAt: time.Now().UTC(),
			},
		},
	}, nil
}

// Service implements Nuqs's offensive verification and verdict engine.
type Service struct {
	Store        *store.Store
	Approve      *approve.Service
	Checks       func() []check.Check
	StepExec     StepExecutor
	RFExec       RFExecutor
	WebRunner    webscan.Runner
	CheckTimeout time.Duration
	MaxRFSeconds int
	Now          func() time.Time

	mu       sync.Mutex
	activeRF map[string]context.CancelFunc
}

// New creates a Service with safe defaults (DryRunStepExecutor and DryRunRFExecutor).
func New(st *store.Store, ap *approve.Service, checks func() []check.Check) *Service {
	return &Service{
		Store:        st,
		Approve:      ap,
		Checks:       checks,
		StepExec:     DryRunStepExecutor{},
		RFExec:       DryRunRFExecutor{},
		CheckTimeout: DefaultCheckTimeout,
		MaxRFSeconds: DefaultMaxRFSeconds,
		activeRF:     map[string]context.CancelFunc{},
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

func (s *Service) maxRFSeconds() int {
	if s.MaxRFSeconds > 0 {
		return s.MaxRFSeconds
	}
	return DefaultMaxRFSeconds
}

func (s *Service) allChecks() []check.Check {
	if s.Checks == nil {
		return nil
	}
	return s.Checks()
}

// ListTechniques returns every built-in Nuqs check exposed as a non-destructive
// verification technique.
func (s *Service) ListTechniques() []Technique {
	var out []Technique
	for _, c := range s.allChecks() {
		in := c.Info()
		out = append(out, Technique{
			ID:            "check:" + in.ID,
			CheckID:       in.ID,
			Title:         in.Title,
			Description:   in.Description,
			Severity:      in.Severity,
			Tier:          model.TierActiveNonDestructive,
			Ports:         slices.Clone(in.Ports),
			Services:      slices.Clone(in.Services),
			Reversibility: "read-only built-in check (no state change)",
		})
	}
	return out
}

// PlannedStep is one proposed step in a verification plan.
type PlannedStep struct {
	Action        string           `json:"action"`
	Target        string           `json:"target"`
	DeclaredTier  model.ActionTier `json:"declared_tier,omitempty"`
	Payload       string           `json:"payload,omitempty"`
	Reversibility string           `json:"reversibility,omitempty"`
	RF            bool             `json:"rf,omitempty"`
}

// PlanRequest submits a verification plan before active or gated execution.
type PlanRequest struct {
	ScanID      int64         `json:"scan_id"`
	FindingID   string        `json:"finding_id,omitempty"`
	Summary     string        `json:"summary"`
	Steps       []PlannedStep `json:"steps"`
	RequestedBy string        `json:"requested_by,omitempty"`
	ApprovalID  string        `json:"approval_id,omitempty"`
}

// PlanOutcome is returned by SubmitPlan.
type PlanOutcome struct {
	Attempt     model.Attempt    `json:"attempt"`
	Pending     bool             `json:"pending,omitempty"`
	Approval    *model.Approval  `json:"approval,omitempty"`
	HighestTier model.ActionTier `json:"highest_tier"`
}

// SubmitPlan validates every step's scope and tier independently in Go,
// persists the plan as an Attempt, and queues a plan-level human approval
// whenever any step is destructive/RF or policy requires approval.
func (s *Service) SubmitPlan(req PlanRequest) (PlanOutcome, error) {
	return s.SubmitPlanContext(context.Background(), req)
}

// SubmitPlanContext is like SubmitPlan but propagates ctx to the approval gate
// so callers can block waiting for human review.
func (s *Service) SubmitPlanContext(ctx context.Context, req PlanRequest) (PlanOutcome, error) {
	if req.ScanID <= 0 {
		return PlanOutcome{}, errors.New("scan_id is required")
	}
	if len(req.Steps) == 0 {
		return PlanOutcome{}, errors.New("plan must contain at least one step")
	}
	run, err := s.Store.Run(req.ScanID)
	if err != nil {
		return PlanOutcome{}, fmt.Errorf("load scan %d: %w", req.ScanID, err)
	}

	now := s.now()
	planID := newID("plan")
	highest := model.TierRead
	steps := make([]model.Step, 0, len(req.Steps))

	for i, ps := range req.Steps {
		if strings.TrimSpace(ps.Action) == "" {
			return PlanOutcome{}, fmt.Errorf("step %d: action is required", i+1)
		}
		classified := approve.Classify(ps.Action, map[string]any{"rf": ps.RF})
		declared := ps.DeclaredTier
		if declared == "" {
			declared = classified
		}
		eff := model.StricterTier(declared, classified)
		if eff.Rank() > highest.Rank() {
			highest = eff
		}

		// Scope re-check in Go for every planned step.
		if ps.RF || eff == model.TierSustainedRF {
			platform := s.Approve.Policy.Platform
			if platform == "" {
				platform = "linux"
			}
			// Scope validation against saved Wi-Fi BSSIDs and PMF status.
			if _, err := approve.CheckRFScope(run, ps.Target, platform); err != nil {
				return PlanOutcome{}, fmt.Errorf("step %d: %w", i+1, err)
			}
		} else if ps.Target != "" {
			if err := approve.CheckHostScope(run, ps.Target); err != nil {
				return PlanOutcome{}, fmt.Errorf("step %d: %w", i+1, err)
			}
		}

		steps = append(steps, model.Step{
			AttemptID: planID,
			Seq:       i + 1,
			Action:    ps.Action,
			Target:    ps.Target,
			Tier:      eff,
			Payload:   ps.Payload,
			Outcome:   "planned",
			StartedAt: now,
		})
	}

	needsPlanReview := highest.Rank() >= model.TierDestructive.Rank()
	dec, err := s.Approve.AuthorizeContext(ctx, approve.Request{
		ScanID:        req.ScanID,
		FindingID:     req.FindingID,
		PlanID:        planID,
		Action:        "redteam.submit_plan",
		Target:        req.Steps[0].Target,
		Args:          map[string]any{"steps": len(req.Steps), "highest_tier": highest},
		DeclaredTier:  model.TierActiveNonDestructive,
		Reversibility: "plan review only (no target action executed yet)",
		RequestedBy:   req.RequestedBy,
		ApprovalID:    req.ApprovalID,
		ForceApproval: needsPlanReview,
	})
	if err != nil {
		return PlanOutcome{HighestTier: highest}, err
	}

	status := "planned"
	var approvalID string
	if dec.Pending && dec.Approval != nil {
		status = "pending_approval"
		approvalID = dec.Approval.ID
	} else if dec.Approval != nil {
		approvalID = dec.Approval.ID
	}

	att := model.Attempt{
		ID:         planID,
		ScanID:     req.ScanID,
		FindingID:  req.FindingID,
		PlanID:     planID,
		Kind:       "plan",
		Target:     req.Steps[0].Target,
		Status:     status,
		Summary:    req.Summary,
		ApprovalID: approvalID,
		Steps:      steps,
		CreatedAt:  now,
	}
	if err := s.Store.SaveAttempt(att); err != nil {
		return PlanOutcome{}, err
	}
	return PlanOutcome{
		Attempt:     att,
		Pending:     dec.Pending,
		Approval:    dec.Approval,
		HighestTier: highest,
	}, nil
}

// VerifyRequest asks the verifier to run a built-in non-destructive check
// against an in-scope finding and produce an evidence-backed verdict.
type VerifyRequest struct {
	ScanID      int64  `json:"scan_id"`
	FindingID   string `json:"finding_id"`
	Technique   string `json:"technique,omitempty"` // optional override, e.g. "check:redis-no-auth" or "redis-no-auth"
	RequestedBy string `json:"requested_by,omitempty"`
	ApprovalID  string `json:"approval_id,omitempty"`
}

// VerifyOutcome returns the attempt, evidence, and resulting verdict.
type VerifyOutcome struct {
	Pending  bool            `json:"pending,omitempty"`
	Approval *model.Approval `json:"approval,omitempty"`
	Attempt  *model.Attempt  `json:"attempt,omitempty"`
	Verdict  *model.Verdict  `json:"verdict,omitempty"`
}

// VerifyFinding runs a built-in non-destructive check against a saved finding's
// host and port, persists the attempt and evidence, and updates the finding's
// exploitability verdict, confidence, and severity.
func (s *Service) VerifyFinding(ctx context.Context, req VerifyRequest) (VerifyOutcome, error) {
	run, finding, svc, err := s.locateFinding(req.ScanID, req.FindingID)
	if err != nil {
		return VerifyOutcome{}, err
	}
	checkID := finding.CheckID
	if req.Technique != "" {
		checkID = strings.TrimPrefix(strings.TrimSpace(req.Technique), "check:")
	}
	chk, ok := s.findCheck(checkID)
	if !ok {
		return VerifyOutcome{}, fmt.Errorf("%w: %q (no built-in check; use record_verdict or submit_plan)", ErrTechniqueNotFound, checkID)
	}

	targetAddr := findingTarget(finding)
	dec, err := s.Approve.AuthorizeContext(ctx, approve.Request{
		ScanID:        run.ID,
		FindingID:     finding.ID,
		Action:        "redteam.verify_finding",
		Target:        targetAddr,
		Args:          map[string]any{"check_id": checkID, "finding_id": finding.ID},
		DeclaredTier:  model.TierActiveNonDestructive,
		Reversibility: "read-only built-in check (no state change)",
		RequestedBy:   req.RequestedBy,
		ApprovalID:    req.ApprovalID,
	})
	if err != nil {
		return VerifyOutcome{}, err
	}
	if dec.Pending {
		return VerifyOutcome{Pending: true, Approval: dec.Approval}, nil
	}

	started := s.now()
	tctx, cancel := context.WithTimeout(ctx, s.checkTimeout())
	defer cancel()

	res, runErr := chk.Run(tctx, check.Target{Host: finding.Host, Service: svc})
	finished := s.now()

	attID := newID("att")
	var (
		verdictKind model.VerdictKind
		reason      string
		conf        model.Confidence
		response    string
		outcome     string
		evKind      string
	)
	switch {
	case runErr != nil:
		verdictKind = model.VerdictBlocked
		reason = fmt.Sprintf("check could not reach or complete against %s: %v", targetAddr, runErr)
		conf = model.Inferred
		response = runErr.Error()
		outcome = "blocked"
		evKind = "mitigation"
	case res != nil:
		verdictKind = model.VerdictConfirmed
		reason = "built-in verification check confirmed the issue directly"
		conf = res.Confidence
		if conf == "" {
			conf = model.Confirmed
		}
		response = res.Evidence
		outcome = "confirmed"
		evKind = "check_result"
	default:
		verdictKind = model.VerdictFalsePositive
		reason = fmt.Sprintf("built-in check %s ran cleanly and did not observe the vulnerable condition", checkID)
		conf = model.Confirmed
		response = "check passed (condition not present)"
		outcome = "not_reproduced"
		evKind = "check_result"
	}

	adjSev := adjustSeverity(finding.Severity, verdictKind, false)
	step := model.Step{
		AttemptID:  attID,
		Seq:        1,
		Action:     "check:" + checkID,
		Target:     targetAddr,
		Tier:       dec.EffectiveTier,
		Payload:    fmt.Sprintf("Nuqs built-in read-only check %q", checkID),
		Response:   response,
		Outcome:    outcome,
		Confidence: conf,
		Evidence: []model.Evidence{
			{Kind: evKind, Label: checkID, Content: response, CapturedAt: finished},
		},
		StartedAt:  started,
		FinishedAt: finished,
	}
	if dec.Approval != nil {
		step.ApprovalID = dec.Approval.ID
	}
	att := model.Attempt{
		ID:         attID,
		ScanID:     run.ID,
		FindingID:  finding.ID,
		Kind:       "verify",
		Technique:  "check:" + checkID,
		Target:     targetAddr,
		Status:     "completed",
		Summary:    reason,
		ApprovalID: step.ApprovalID,
		Steps:      []model.Step{step},
		CreatedAt:  started,
		FinishedAt: finished,
	}
	if err := s.Store.SaveAttempt(att); err != nil {
		return VerifyOutcome{}, err
	}

	verdict := &model.Verdict{
		ScanID:           run.ID,
		FindingID:        finding.ID,
		AttemptID:        attID,
		Verdict:          verdictKind,
		Reason:           reason,
		Confidence:       conf,
		OriginalSeverity: finding.Severity,
		AdjustedSeverity: adjSev,
		EvidenceSummary:  response,
		RecordedAt:       finished,
	}
	if err := s.Store.SaveVerdict(verdict); err != nil {
		return VerifyOutcome{}, err
	}

	s.Approve.RecordOutcome(req.RequestedBy, "redteam.verify_finding", targetAddr, step.ApprovalID, dec.EffectiveTier, true, "executed", fmt.Sprintf("verdict=%s severity=%s->%s", verdictKind, finding.Severity, adjSev))
	return VerifyOutcome{Attempt: &att, Verdict: verdict}, nil
}

// VerdictRequest records a reasoned exploitability verdict for a finding.
type VerdictRequest struct {
	ScanID        int64             `json:"scan_id"`
	FindingID     string            `json:"finding_id"`
	AttemptID     string            `json:"attempt_id,omitempty"`
	Verdict       model.VerdictKind `json:"verdict"`
	Reason        string            `json:"reason"`
	Evidence      string            `json:"evidence,omitempty"`
	EasierThanCVE bool              `json:"easier_than_cve,omitempty"`
	RequestedBy   string            `json:"requested_by,omitempty"`
}

// RecordVerdict validates and saves a verdict, feeding it back into the
// finding's exploitability, confidence, and severity.
func (s *Service) RecordVerdict(req VerdictRequest) (model.Verdict, error) {
	if !req.Verdict.Valid() {
		return model.Verdict{}, fmt.Errorf("invalid verdict %q", req.Verdict)
	}
	if strings.TrimSpace(req.Reason) == "" {
		return model.Verdict{}, errors.New("reason is required when recording a verdict")
	}
	run, finding, _, err := s.locateFinding(req.ScanID, req.FindingID)
	if err != nil {
		return model.Verdict{}, err
	}

	dec, err := s.Approve.Authorize(approve.Request{
		ScanID:       run.ID,
		FindingID:    finding.ID,
		Action:       "redteam.record_verdict",
		Target:       findingTarget(finding),
		Args:         map[string]any{"verdict": req.Verdict, "easier_than_cve": req.EasierThanCVE},
		DeclaredTier: model.TierActiveNonDestructive,
		RequestedBy:  req.RequestedBy,
	})
	if err != nil {
		return model.Verdict{}, err
	}
	if dec.Pending {
		return model.Verdict{}, fmt.Errorf("recording verdict requires approval %s", dec.Approval.ID)
	}

	conf := model.Confirmed
	if req.Verdict == model.VerdictInconclusive {
		conf = model.Inferred
	}
	adj := adjustSeverity(finding.Severity, req.Verdict, req.EasierThanCVE)
	v := model.Verdict{
		ScanID:           run.ID,
		FindingID:        finding.ID,
		AttemptID:        req.AttemptID,
		Verdict:          req.Verdict,
		Reason:           req.Reason,
		Confidence:       conf,
		OriginalSeverity: finding.Severity,
		AdjustedSeverity: adj,
		EvidenceSummary:  req.Evidence,
		RecordedAt:       s.now(),
	}
	if err := s.Store.SaveVerdict(&v); err != nil {
		return model.Verdict{}, err
	}
	s.Approve.RecordOutcome(req.RequestedBy, "redteam.record_verdict", findingTarget(finding), "", dec.EffectiveTier, true, "executed", fmt.Sprintf("verdict=%s", req.Verdict))
	return v, nil
}

// StepRequest runs one higher-tier gated verification step after a plan has
// been submitted and a human has approved this specific step.
type StepRequest struct {
	ScanID        int64            `json:"scan_id"`
	FindingID     string           `json:"finding_id,omitempty"`
	PlanID        string           `json:"plan_id"`
	Action        string           `json:"action"`
	Target        string           `json:"target"`
	Payload       string           `json:"payload,omitempty"`
	DeclaredTier  model.ActionTier `json:"declared_tier,omitempty"`
	Reversibility string           `json:"reversibility,omitempty"`
	RequestedBy   string           `json:"requested_by,omitempty"`
	ApprovalID    string           `json:"approval_id,omitempty"`
}

// StepOutcome returns either a pending approval or the completed step attempt.
type StepOutcome struct {
	Pending  bool            `json:"pending,omitempty"`
	Approval *model.Approval `json:"approval,omitempty"`
	Attempt  *model.Attempt  `json:"attempt,omitempty"`
}

// RunGatedStep enforces plan-first review, --allow-destructive, scope checks,
// and single-use per-step human approval before delegating to StepExec.
func (s *Service) RunGatedStep(ctx context.Context, req StepRequest) (StepOutcome, error) {
	if strings.TrimSpace(req.PlanID) == "" {
		return StepOutcome{}, ErrPlanRequired
	}
	plan, err := s.Store.GetAttempt(req.PlanID)
	if err != nil {
		return StepOutcome{}, fmt.Errorf("%w: %v", ErrPlanRequired, err)
	}
	if plan.Kind != "plan" || plan.ScanID != req.ScanID {
		return StepOutcome{}, fmt.Errorf("%w: %q is not a plan for scan %d", ErrPlanRequired, req.PlanID, req.ScanID)
	}
	if strings.TrimSpace(req.Action) == "" {
		return StepOutcome{}, errors.New("action is required")
	}

	dec, err := s.Approve.AuthorizeContext(ctx, approve.Request{
		ScanID:        req.ScanID,
		FindingID:     req.FindingID,
		PlanID:        req.PlanID,
		Action:        "redteam.run_step",
		Target:        req.Target,
		Args:          map[string]any{"step_action": req.Action, "plan_id": req.PlanID, "destructive": true},
		DeclaredTier:  req.DeclaredTier,
		Reversibility: req.Reversibility,
		RequestedBy:   req.RequestedBy,
		ApprovalID:    req.ApprovalID,
	})
	if err != nil {
		return StepOutcome{}, err
	}
	if dec.Pending {
		return StepOutcome{Pending: true, Approval: dec.Approval}, nil
	}

	exec := s.StepExec
	if exec == nil {
		exec = DryRunStepExecutor{}
	}
	started := s.now()
	res, execErr := exec.Execute(ctx, StepExecution{
		ScanID:    req.ScanID,
		FindingID: req.FindingID,
		PlanID:    req.PlanID,
		Action:    req.Action,
		Target:    req.Target,
		Payload:   req.Payload,
		Tier:      dec.EffectiveTier,
	})
	finished := s.now()

	attID := newID("att")
	status := "completed"
	outcome := res.Outcome
	response := res.Response
	if execErr != nil {
		status = "failed"
		outcome = "error"
		response = execErr.Error()
	}
	var approvalID string
	if dec.Approval != nil {
		approvalID = dec.Approval.ID
	}
	att := model.Attempt{
		ID:         attID,
		ScanID:     req.ScanID,
		FindingID:  req.FindingID,
		PlanID:     req.PlanID,
		Kind:       "step",
		Technique:  req.Action,
		Target:     req.Target,
		Status:     status,
		Summary:    response,
		ApprovalID: approvalID,
		Steps: []model.Step{
			{
				AttemptID:  attID,
				Seq:        1,
				Action:     req.Action,
				Target:     req.Target,
				Tier:       dec.EffectiveTier,
				Payload:    req.Payload,
				Response:   response,
				Outcome:    outcome,
				Confidence: res.Confidence,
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
		return StepOutcome{}, err
	}
	s.Approve.RecordOutcome(req.RequestedBy, "redteam.run_step", req.Target, approvalID, dec.EffectiveTier, true, status, response)
	if execErr != nil {
		return StepOutcome{Attempt: &att}, execErr
	}
	return StepOutcome{Attempt: &att}, nil
}

// RFRequest starts a bounded sustained/RF verification scoped strictly to one
// BSSID from a saved Wi-Fi scan.
type RFRequest struct {
	ScanID          int64  `json:"scan_id"`
	BSSID           string `json:"bssid"`
	DurationSeconds int    `json:"duration_seconds"`
	// Client, when set, targets one client MAC instead of broadcasting the
	// deauth to every client on the AP.
	Client      string `json:"client,omitempty"`
	RequestedBy string `json:"requested_by,omitempty"`
	ApprovalID  string `json:"approval_id,omitempty"`
}

// RFOutcome returns either a pending approval or the RF attempt result.
type RFOutcome struct {
	Pending     bool               `json:"pending,omitempty"`
	Approval    *model.Approval    `json:"approval,omitempty"`
	Attempt     *model.Attempt     `json:"attempt,omitempty"`
	AccessPoint *model.AccessPoint `json:"access_point,omitempty"`
}

// StartRFCheck enforces Linux-only execution, saved Wi-Fi BSSID scope,
// refusal on PMF-required APs, --allow-destructive, human approval, and a hard
// time limit with an explicit stop handle.
func (s *Service) StartRFCheck(ctx context.Context, req RFRequest) (RFOutcome, error) {
	if req.DurationSeconds <= 0 || req.DurationSeconds > s.maxRFSeconds() {
		return RFOutcome{}, fmt.Errorf("%w (got %d, max %d)", ErrInvalidRFDuration, req.DurationSeconds, s.maxRFSeconds())
	}

	dec, err := s.Approve.AuthorizeContext(ctx, approve.Request{
		ScanID:        req.ScanID,
		Action:        "redteam.start_rf_check",
		Target:        req.BSSID,
		Args:          map[string]any{"bssid": req.BSSID, "duration_seconds": req.DurationSeconds, "client": req.Client, "rf": true},
		DeclaredTier:  model.TierSustainedRF,
		Reversibility: fmt.Sprintf("bounded RF check (%ds max, stoppable immediately); briefly switches the Wi-Fi radio into monitor mode via airmon-ng and restores managed mode automatically on teardown, so host Wi-Fi drops for the run and comes back on its own", req.DurationSeconds),
		RequestedBy:   req.RequestedBy,
		ApprovalID:    req.ApprovalID,
		RF:            true,
	})
	if err != nil {
		return RFOutcome{}, err
	}
	if dec.Pending {
		return RFOutcome{Pending: true, Approval: dec.Approval, AccessPoint: dec.MatchedAP}, nil
	}

	attID := newID("rf")
	dur := time.Duration(req.DurationSeconds) * time.Second
	runCtx, cancel := context.WithTimeout(ctx, dur)
	s.mu.Lock()
	if s.activeRF == nil {
		s.activeRF = map[string]context.CancelFunc{}
	}
	s.activeRF[attID] = cancel
	s.mu.Unlock()
	defer func() {
		cancel()
		s.mu.Lock()
		delete(s.activeRF, attID)
		s.mu.Unlock()
	}()

	exec := s.RFExec
	if exec == nil {
		exec = DryRunRFExecutor{}
	}
	started := s.now()
	res, execErr := exec.Run(runCtx, RFExecution{
		ScanID:      req.ScanID,
		AccessPoint: *dec.MatchedAP,
		Duration:    dur,
		Client:      req.Client,
	})
	finished := s.now()

	status := "completed"
	outcome := "completed"
	if res.StoppedEarly {
		status = "stopped"
		outcome = "stopped"
	}
	summary := res.Summary
	if execErr != nil {
		status = "failed"
		outcome = "error"
		summary = execErr.Error()
	}
	var approvalID string
	if dec.Approval != nil {
		approvalID = dec.Approval.ID
	}
	att := model.Attempt{
		ID:         attID,
		ScanID:     req.ScanID,
		Kind:       "rf",
		Technique:  "rf:bounded_check",
		Target:     dec.MatchedAP.BSSID,
		Status:     status,
		Summary:    summary,
		ApprovalID: approvalID,
		Steps: []model.Step{
			{
				AttemptID:  attID,
				Seq:        1,
				Action:     "redteam.start_rf_check",
				Target:     dec.MatchedAP.BSSID,
				Tier:       dec.EffectiveTier,
				Payload:    fmt.Sprintf("ssid=%q bssid=%s channel=%d pmf=%s duration=%s", dec.MatchedAP.SSID, dec.MatchedAP.BSSID, dec.MatchedAP.Channel, dec.MatchedAP.PMF, dur),
				Response:   summary,
				Outcome:    outcome,
				Confidence: model.Inferred,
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
		return RFOutcome{}, err
	}
	s.Approve.RecordOutcome(req.RequestedBy, "redteam.start_rf_check", dec.MatchedAP.BSSID, approvalID, dec.EffectiveTier, true, status, summary)
	if execErr != nil {
		return RFOutcome{Attempt: &att, AccessPoint: dec.MatchedAP}, execErr
	}
	return RFOutcome{Attempt: &att, AccessPoint: dec.MatchedAP}, nil
}

// StopRFCheck immediately cancels an active RF run by attempt ID.
func (s *Service) StopRFCheck(attemptID, actor string) error {
	s.mu.Lock()
	cancel, ok := s.activeRF[attemptID]
	s.mu.Unlock()
	if !ok {
		return fmt.Errorf("%w: %s", ErrRFRunNotActive, attemptID)
	}
	cancel()
	s.Approve.RecordOutcome(actor, "redteam.stop_rf_check", attemptID, "", model.TierActiveNonDestructive, true, "stopped", "operator or agent requested immediate RF stop")
	return nil
}

// ReportData bundles everything needed to render a scan's verification and
// pen-test report.
type ReportData struct {
	Run          store.Run               `json:"run"`
	Findings     []model.Finding         `json:"findings"`
	Attempts     []model.Attempt         `json:"attempts"`
	Verdicts     []model.Verdict         `json:"verdicts"`
	Remediations []model.RemediationPlan `json:"remediations"`
}

// BuildReport gathers the scan, findings, verification attempts, evidence,
// verdicts, and remediation plans for scanID.
func (s *Service) BuildReport(scanID int64) (ReportData, error) {
	run, err := s.Store.Run(scanID)
	if err != nil {
		return ReportData{}, err
	}
	attempts, err := s.Store.ListAttempts(scanID)
	if err != nil {
		return ReportData{}, err
	}
	verdicts, err := s.Store.ListVerdicts(scanID)
	if err != nil {
		return ReportData{}, err
	}
	rems, err := s.Store.ListRemediations(scanID)
	if err != nil {
		return ReportData{}, err
	}
	var findings []model.Finding
	if run.Report != nil {
		findings = run.Report.Findings
	}
	return ReportData{
		Run:          run,
		Findings:     findings,
		Attempts:     attempts,
		Verdicts:     verdicts,
		Remediations: rems,
	}, nil
}

func (s *Service) locateFinding(scanID int64, findingID string) (store.Run, model.Finding, model.Service, error) {
	run, err := s.Store.Run(scanID)
	if err != nil {
		return store.Run{}, model.Finding{}, model.Service{}, err
	}
	if run.Report == nil {
		return run, model.Finding{}, model.Service{}, ErrFindingNotFound
	}
	for _, f := range run.Report.Findings {
		if f.ID == findingID {
			svc := model.Service{Port: f.Port, Protocol: f.Protocol}
			for _, h := range run.Report.Hosts {
				if strings.EqualFold(h.Address, f.Host) {
					for _, hs := range h.Services {
						if hs.Port == f.Port && strings.EqualFold(hs.Protocol, f.Protocol) {
							svc = hs
							break
						}
					}
				}
			}
			return run, f, svc, nil
		}
	}
	return run, model.Finding{}, model.Service{}, fmt.Errorf("%w: %s", ErrFindingNotFound, findingID)
}

func (s *Service) findCheck(checkID string) (check.Check, bool) {
	for _, c := range s.allChecks() {
		if strings.EqualFold(c.Info().ID, checkID) {
			return c, true
		}
	}
	return nil, false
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

func adjustSeverity(orig model.Severity, verdict model.VerdictKind, easierThanCVE bool) model.Severity {
	switch verdict {
	case model.VerdictConfirmed:
		if easierThanCVE && orig < model.Critical {
			return orig + 1
		}
		return orig
	case model.VerdictBlocked:
		if orig > model.Low {
			return orig - 1
		}
		return orig
	case model.VerdictFalsePositive:
		return model.Info
	default:
		return orig
	}
}

func newID(prefix string) string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return prefix + "-" + hex.EncodeToString(b[:])
}
