// Types for MCP safety gating, verification attempts, verdicts, approvals,
// audit logging, and defensive remediation plans.

package model

import (
	"fmt"
	"strings"
	"time"
)

// ActionTier classifies the risk level of an agent-requested action.
// Go always computes its own tier independently of what the model declares,
// and the stricter tier wins.
type ActionTier string

// Action tiers ordered from least risky to most risky.
const (
	// TierRead inspects saved scan data with no network or host side effects.
	TierRead ActionTier = "read"
	// TierActiveNonDestructive sends read-only probes or runs built-in checks.
	TierActiveNonDestructive ActionTier = "active_non_destructive"
	// TierDestructive could crash, write, change state, or disrupt a service.
	TierDestructive ActionTier = "destructive"
	// TierSustainedRF covers time-bounded wireless/RF operations scoped to an AP.
	TierSustainedRF ActionTier = "sustained_rf"
)

// Valid reports whether t is a known action tier.
func (t ActionTier) Valid() bool {
	switch t {
	case TierRead, TierActiveNonDestructive, TierDestructive, TierSustainedRF:
		return true
	default:
		return false
	}
}

// Rank returns a numeric strictness score (higher means stricter controls).
// Unknown values fail closed with the highest rank.
func (t ActionTier) Rank() int {
	switch t {
	case TierRead:
		return 0
	case TierActiveNonDestructive:
		return 1
	case TierDestructive:
		return 2
	case TierSustainedRF:
		return 3
	default:
		return 4
	}
}

// ParseActionTier turns a string into an ActionTier.
func ParseActionTier(s string) (ActionTier, error) {
	t := ActionTier(strings.ToLower(strings.TrimSpace(s)))
	if !t.Valid() {
		return "", fmt.Errorf("unknown action tier %q", s)
	}
	return t, nil
}

// StricterTier returns whichever of a and b requires tighter controls.
// If either tier is unrecognized, it fails closed to TierSustainedRF.
func StricterTier(a, b ActionTier) ActionTier {
	if !a.Valid() || !b.Valid() {
		return TierSustainedRF
	}
	if b.Rank() > a.Rank() {
		return b
	}
	return a
}

// ApprovalStatus tracks the lifecycle of a human-in-the-loop approval request.
type ApprovalStatus string

// Approval lifecycle states.
const (
	ApprovalPending  ApprovalStatus = "pending"
	ApprovalApproved ApprovalStatus = "approved"
	ApprovalDenied   ApprovalStatus = "denied"
	ApprovalExpired  ApprovalStatus = "expired"
	ApprovalExecuted ApprovalStatus = "executed"
)

// Valid reports whether s is a recognized approval status.
func (s ApprovalStatus) Valid() bool {
	switch s {
	case ApprovalPending, ApprovalApproved, ApprovalDenied, ApprovalExpired, ApprovalExecuted:
		return true
	default:
		return false
	}
}

// Approval is one human-in-the-loop gate record created when a tool call
// requires operator review before running.
type Approval struct {
	ID             string         `json:"id"`
	ScanID         int64          `json:"scan_id,omitempty"`
	FindingID      string         `json:"finding_id,omitempty"`
	PlanID         string         `json:"plan_id,omitempty"`
	Action         string         `json:"action"`
	Target         string         `json:"target,omitempty"`
	Args           string         `json:"args,omitempty"` // JSON-encoded arguments
	DeclaredTier   ActionTier     `json:"declared_tier"`
	ClassifiedTier ActionTier     `json:"classified_tier"`
	EffectiveTier  ActionTier     `json:"effective_tier"`
	Reversibility  string         `json:"reversibility"`
	Status         ApprovalStatus `json:"status"`
	RequestedBy    string         `json:"requested_by,omitempty"`
	DecidedBy      string         `json:"decided_by,omitempty"`
	Reason         string         `json:"reason,omitempty"`
	CreatedAt      time.Time      `json:"created_at"`
	DecidedAt      time.Time      `json:"decided_at,omitempty"`
}

// AuditEntry is one immutable row in the append-only audit log.
// Every MCP call, approval decision, scope check, and action outcome is recorded.
type AuditEntry struct {
	ID            int64      `json:"id"`
	Timestamp     time.Time  `json:"timestamp"`
	Actor         string     `json:"actor"`
	Tool          string     `json:"tool"`
	Target        string     `json:"target,omitempty"`
	Args          string     `json:"args,omitempty"`
	DeclaredTier  ActionTier `json:"declared_tier,omitempty"`
	EffectiveTier ActionTier `json:"effective_tier"`
	ApprovalID    string     `json:"approval_id,omitempty"`
	ScopeOK       bool       `json:"scope_ok"`
	Outcome       string     `json:"outcome"` // e.g. "allowed", "pending", "denied", "refused", "executed", "error"
	Detail        string     `json:"detail,omitempty"`
}

// VerdictKind classifies the real-world exploitability verdict for a finding.
type VerdictKind string

// Verification verdicts from MCP-DESIGN.md.
const (
	// VerdictConfirmed means exploitation or exposure was verified with evidence.
	VerdictConfirmed VerdictKind = "confirmed"
	// VerdictBlocked means the vulnerable version exists, but exploitation did
	// not work due to firewall, auth, mitigation, or reachability.
	VerdictBlocked VerdictKind = "blocked"
	// VerdictExposed means preconditions were met, stopped at a safety boundary.
	VerdictExposed VerdictKind = "exposed"
	// VerdictFalsePositive means the condition required by the CVE is not met.
	VerdictFalsePositive VerdictKind = "false_positive"
	// VerdictInconclusive means verification could not establish a clear outcome.
	VerdictInconclusive VerdictKind = "inconclusive"
)

// Valid reports whether v is a known verdict kind.
func (v VerdictKind) Valid() bool {
	switch v {
	case VerdictConfirmed, VerdictBlocked, VerdictExposed, VerdictFalsePositive, VerdictInconclusive:
		return true
	default:
		return false
	}
}

// ParseVerdictKind turns a string into a VerdictKind.
func ParseVerdictKind(s string) (VerdictKind, error) {
	v := VerdictKind(strings.ToLower(strings.TrimSpace(s)))
	if !v.Valid() {
		return "", fmt.Errorf("unknown verdict %q", s)
	}
	return v, nil
}

// Label returns a human-friendly short badge label for the UI and reports.
func (v VerdictKind) Label() string {
	switch v {
	case VerdictConfirmed:
		return "confirmed"
	case VerdictBlocked:
		return "blocked"
	case VerdictExposed:
		return "exposed"
	case VerdictFalsePositive:
		return "false positive"
	case VerdictInconclusive:
		return "inconclusive"
	default:
		return string(v)
	}
}

// Evidence is one captured artifact from a verification or remediation step.
type Evidence struct {
	Kind       string    `json:"kind"` // e.g. "check_result", "probe", "response", "mitigation", "rollback"
	Label      string    `json:"label"`
	Content    string    `json:"content"`
	CapturedAt time.Time `json:"captured_at"`
}

// Step is one action executed or planned inside an Attempt.
type Step struct {
	ID         int64      `json:"id"`
	AttemptID  string     `json:"attempt_id"`
	Seq        int        `json:"seq"`
	Action     string     `json:"action"`
	Target     string     `json:"target,omitempty"`
	Tier       ActionTier `json:"tier"`
	Payload    string     `json:"payload,omitempty"`
	Response   string     `json:"response,omitempty"`
	Outcome    string     `json:"outcome"`
	Confidence Confidence `json:"confidence,omitempty"`
	ApprovalID string     `json:"approval_id,omitempty"`
	Evidence   []Evidence `json:"evidence,omitempty"`
	StartedAt  time.Time  `json:"started_at"`
	FinishedAt time.Time  `json:"finished_at,omitempty"`
}

// Attempt groups one verification plan, check run, gated step, RF run, or
// remediation verification against a scan/finding.
type Attempt struct {
	ID         string    `json:"id"`
	ScanID     int64     `json:"scan_id"`
	FindingID  string    `json:"finding_id,omitempty"`
	PlanID     string    `json:"plan_id,omitempty"`
	Kind       string    `json:"kind"` // "plan", "verify", "step", "rf", "remediate"
	Technique  string    `json:"technique,omitempty"`
	Target     string    `json:"target,omitempty"`
	Status     string    `json:"status"` // "planned", "pending_approval", "running", "completed", "stopped", "denied", "failed"
	Summary    string    `json:"summary,omitempty"`
	ApprovalID string    `json:"approval_id,omitempty"`
	Steps      []Step    `json:"steps,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	FinishedAt time.Time `json:"finished_at,omitempty"`
}

// Verdict records the verification outcome for a finding and how it adjusts
// confidence and severity.
type Verdict struct {
	ID               int64       `json:"id"`
	ScanID           int64       `json:"scan_id"`
	FindingID        string      `json:"finding_id"`
	AttemptID        string      `json:"attempt_id,omitempty"`
	Verdict          VerdictKind `json:"verdict"`
	Reason           string      `json:"reason"`
	Confidence       Confidence  `json:"confidence"`
	OriginalSeverity Severity    `json:"original_severity"`
	AdjustedSeverity Severity    `json:"adjusted_severity"`
	EvidenceSummary  string      `json:"evidence_summary,omitempty"`
	RecordedAt       time.Time   `json:"recorded_at"`
}

// RemediationAction is one concrete change proposed by the defensive agent.
type RemediationAction struct {
	Kind        string `json:"kind"` // "patch", "config", "firewall", "disable_service"
	Description string `json:"description"`
	Command     string `json:"command,omitempty"`
	Reversible  bool   `json:"reversible"`
	Rollback    string `json:"rollback,omitempty"`
}

// RemediationPlan is a defensive remediation proposal for a finding or By-fix
// group, including human-gate tracking, rollback notes, and verify-after result.
type RemediationPlan struct {
	ID            string              `json:"id"`
	ScanID        int64               `json:"scan_id"`
	FindingID     string              `json:"finding_id,omitempty"`
	FixGroup      string              `json:"fix_group,omitempty"`
	Title         string              `json:"title"`
	Target        string              `json:"target,omitempty"`
	Actions       []RemediationAction `json:"actions"`
	RollbackNotes string              `json:"rollback_notes"`
	Status        string              `json:"status"` // "proposed", "pending_approval", "applied", "verified", "verify_failed", "denied"
	ApprovalID    string              `json:"approval_id,omitempty"`
	Verified      bool                `json:"verified"`
	VerifyDetail  string              `json:"verify_detail,omitempty"`
	CreatedAt     time.Time           `json:"created_at"`
	UpdatedAt     time.Time           `json:"updated_at"`
}
