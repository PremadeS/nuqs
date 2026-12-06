// Authorization gate, human-in-the-loop approval queue, and mandatory audit log.

package approve

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/nuqs-org/nuqs/internal/model"
	"github.com/nuqs-org/nuqs/internal/store"
)

// Policy configures what the safety gate permits. Defaults are fail-safe:
// destructive and apply actions are refused unless explicitly enabled.
type Policy struct {
	// ReadOnly refuses every action stricter than TierRead.
	ReadOnly bool
	// AllowDestructive corresponds to --allow-destructive. Even when true,
	// every destructive and RF step still requires human approval.
	AllowDestructive bool
	// AllowApply permits human-gated defensive remediation apply steps.
	AllowApply bool
	// RequireApprovalForActive optionally gates TierActiveNonDestructive steps
	// behind human approval.
	RequireApprovalForActive bool
	// Platform overrides runtime.GOOS for testing OS-specific RF checks.
	Platform string
	// ApprovalWaitTimeout makes AuthorizeContext block waiting for a human
	// approve/deny decision before returning. Zero disables blocking.
	ApprovalWaitTimeout time.Duration
}

// Request describes one action an agent or caller wants to execute.
type Request struct {
	ScanID        int64
	FindingID     string
	PlanID        string
	Action        string
	Target        string
	Args          map[string]any
	DeclaredTier  model.ActionTier
	Reversibility string
	RequestedBy   string
	ApprovalID    string
	RF            bool
	// ForceApproval requires a human approval even for lower-tier actions
	// (used for plan review or explicit operator confirmation).
	ForceApproval bool
}

// Decision is the result of Service.Authorize.
type Decision struct {
	Allowed        bool               `json:"allowed"`
	Pending        bool               `json:"pending,omitempty"`
	DeclaredTier   model.ActionTier   `json:"declared_tier"`
	ClassifiedTier model.ActionTier   `json:"classified_tier"`
	EffectiveTier  model.ActionTier   `json:"effective_tier"`
	Approval       *model.Approval    `json:"approval,omitempty"`
	MatchedAP      *model.AccessPoint `json:"matched_ap,omitempty"`
}

// Service enforces tiers, scope checks, human approvals, and append-only auditing.
type Service struct {
	Store        *store.Store
	Policy       Policy
	Now          func() time.Time
	PollInterval time.Duration

	mu      sync.Mutex
	waiters map[chan struct{}]struct{}
}

// New creates a Service backed by st with the provided Policy.
func New(st *store.Store, policy Policy) *Service {
	return &Service{Store: st, Policy: policy}
}

func (s *Service) pollInterval() time.Duration {
	if s.PollInterval > 0 {
		return s.PollInterval
	}
	return 250 * time.Millisecond
}

// Subscribe returns a channel that is signalled whenever an approval is created
// or decided in-process, along with an unsubscribe function.
func (s *Service) Subscribe() (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	s.mu.Lock()
	if s.waiters == nil {
		s.waiters = map[chan struct{}]struct{}{}
	}
	s.waiters[ch] = struct{}{}
	s.mu.Unlock()
	return ch, func() {
		s.mu.Lock()
		delete(s.waiters, ch)
		s.mu.Unlock()
	}
}

func (s *Service) notify() {
	s.mu.Lock()
	for ch := range s.waiters {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	s.mu.Unlock()
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) platform() string {
	if s.Policy.Platform != "" {
		return s.Policy.Platform
	}
	return runtime.GOOS
}

// Authorize evaluates scope, action tier, policy flags, and human approval for
// req. Every decision—allowed, pending, or refused—is written to the
// append-only audit log.
func (s *Service) Authorize(req Request) (Decision, error) {
	return s.AuthorizeContext(context.Background(), req)
}

// AuthorizeContext evaluates req like Authorize, and when Policy.ApprovalWaitTimeout
// is positive and human approval is pending, blocks until the operator approves
// or denies the request (or ctx / timeout expires).
func (s *Service) AuthorizeContext(ctx context.Context, req Request) (Decision, error) {
	actor := req.RequestedBy
	if actor == "" {
		actor = "mcp-agent"
	}
	argsJSON := encodeArgs(req.Args)

	// 1. Go independently classifies the action; stricter tier wins.
	classified := Classify(req.Action, req.Args)
	if req.RF {
		classified = model.StricterTier(classified, model.TierSustainedRF)
	}
	declared := req.DeclaredTier
	if declared == "" {
		declared = classified
	}
	effective := model.StricterTier(declared, classified)

	dec := Decision{
		DeclaredTier:   declared,
		ClassifiedTier: classified,
		EffectiveTier:  effective,
	}

	// 2. Read-only mode blocks everything above TierRead.
	if s.Policy.ReadOnly && effective != model.TierRead {
		s.audit(actor, req.Action, req.Target, argsJSON, declared, effective, req.ApprovalID, false, "refused", ErrReadOnly.Error())
		return dec, ErrReadOnly
	}

	// 3. Scope verification against saved scan data.
	scopeOK := true
	if effective == model.TierSustainedRF || req.RF {
		if req.ScanID <= 0 {
			s.audit(actor, req.Action, req.Target, argsJSON, declared, effective, req.ApprovalID, false, "refused", "RF action requires a saved Wi-Fi scan ID")
			return dec, fmt.Errorf("%w: RF action requires a saved Wi-Fi scan ID", ErrOutOfScope)
		}
		run, err := s.Store.Run(req.ScanID)
		if err != nil {
			s.audit(actor, req.Action, req.Target, argsJSON, declared, effective, req.ApprovalID, false, "refused", err.Error())
			return dec, fmt.Errorf("load scan %d for RF scope: %w", req.ScanID, err)
		}
		ap, err := CheckRFScope(run, req.Target, s.platform())
		if err != nil {
			s.audit(actor, req.Action, req.Target, argsJSON, declared, effective, req.ApprovalID, false, "refused", err.Error())
			return dec, err
		}
		dec.MatchedAP = &ap
	} else if req.ScanID > 0 && req.Target != "" && effective != model.TierRead {
		run, err := s.Store.Run(req.ScanID)
		if err != nil {
			s.audit(actor, req.Action, req.Target, argsJSON, declared, effective, req.ApprovalID, false, "refused", err.Error())
			return dec, fmt.Errorf("load scan %d for scope check: %w", req.ScanID, err)
		}
		if err := CheckHostScope(run, req.Target); err != nil {
			s.audit(actor, req.Action, req.Target, argsJSON, declared, effective, req.ApprovalID, false, "refused", err.Error())
			return dec, err
		}
	}

	// 4. Policy flag enforcement for destructive / apply / RF tiers.
	if effective == model.TierSustainedRF && !s.Policy.AllowDestructive {
		s.audit(actor, req.Action, req.Target, argsJSON, declared, effective, req.ApprovalID, scopeOK, "refused", ErrDestructiveDisabled.Error())
		return dec, ErrDestructiveDisabled
	}
	if effective == model.TierDestructive {
		if strings.EqualFold(req.Action, "remediate.apply_plan") {
			if !s.Policy.AllowApply && !s.Policy.AllowDestructive {
				s.audit(actor, req.Action, req.Target, argsJSON, declared, effective, req.ApprovalID, scopeOK, "refused", ErrApplyDisabled.Error())
				return dec, ErrApplyDisabled
			}
		} else if !s.Policy.AllowDestructive {
			s.audit(actor, req.Action, req.Target, argsJSON, declared, effective, req.ApprovalID, scopeOK, "refused", ErrDestructiveDisabled.Error())
			return dec, ErrDestructiveDisabled
		}
	}

	// 5. Determine whether human approval is required.
	needsApproval := req.ForceApproval
	switch effective {
	case model.TierRead:
		// Never requires approval unless explicitly forced.
	case model.TierActiveNonDestructive:
		if s.Policy.RequireApprovalForActive {
			needsApproval = true
		}
	case model.TierDestructive, model.TierSustainedRF:
		needsApproval = true
	default:
		needsApproval = true
	}

	if !needsApproval {
		dec.Allowed = true
		s.audit(actor, req.Action, req.Target, argsJSON, declared, effective, "", scopeOK, "allowed", "tier permitted without approval")
		return dec, nil
	}

	// 6. If caller supplied an ApprovalID, verify and consume it atomically.
	if req.ApprovalID != "" {
		ap, err := s.Store.GetApproval(req.ApprovalID)
		if err != nil {
			s.audit(actor, req.Action, req.Target, argsJSON, declared, effective, req.ApprovalID, scopeOK, "refused", err.Error())
			return dec, err
		}
		if ap.Action != req.Action || ap.ScanID != req.ScanID || !strings.EqualFold(ap.Target, req.Target) {
			s.audit(actor, req.Action, req.Target, argsJSON, declared, effective, req.ApprovalID, scopeOK, "refused", ErrApprovalMismatch.Error())
			return dec, ErrApprovalMismatch
		}
		switch ap.Status {
		case model.ApprovalPending:
			dec.Pending = true
			dec.Approval = &ap
			s.audit(actor, req.Action, req.Target, argsJSON, declared, effective, ap.ID, scopeOK, "pending", "awaiting human decision")
			if s.Policy.ApprovalWaitTimeout > 0 {
				return s.awaitAndConsume(ctx, dec, ap, actor, req.Action, req.Target, argsJSON, declared, effective, scopeOK)
			}
			return dec, nil
		case model.ApprovalApproved:
			if err := s.Store.MarkApprovalExecuted(ap.ID); err != nil {
				s.audit(actor, req.Action, req.Target, argsJSON, declared, effective, ap.ID, scopeOK, "refused", err.Error())
				return dec, err
			}
			ap.Status = model.ApprovalExecuted
			dec.Allowed = true
			dec.Approval = &ap
			s.audit(actor, req.Action, req.Target, argsJSON, declared, effective, ap.ID, scopeOK, "allowed", "human approval consumed")
			return dec, nil
		default:
			msg := fmt.Sprintf("%s (status: %s)", ErrApprovalNotApproved, ap.Status)
			s.audit(actor, req.Action, req.Target, argsJSON, declared, effective, ap.ID, scopeOK, "denied", msg)
			return dec, fmt.Errorf("%w: status is %s", ErrApprovalNotApproved, ap.Status)
		}
	}

	// 7. Create a new pending approval for human review.
	rev := req.Reversibility
	if rev == "" {
		rev = defaultReversibility(effective)
	}
	ap := model.Approval{
		ID:             newID("apr"),
		ScanID:         req.ScanID,
		FindingID:      req.FindingID,
		PlanID:         req.PlanID,
		Action:         req.Action,
		Target:         req.Target,
		Args:           argsJSON,
		DeclaredTier:   declared,
		ClassifiedTier: classified,
		EffectiveTier:  effective,
		Reversibility:  rev,
		Status:         model.ApprovalPending,
		RequestedBy:    actor,
		CreatedAt:      s.now(),
	}
	if err := s.Store.CreateApproval(ap); err != nil {
		return dec, err
	}
	s.notify()
	dec.Pending = true
	dec.Approval = &ap
	s.audit(actor, req.Action, req.Target, argsJSON, declared, effective, ap.ID, scopeOK, "pending", "created pending approval")
	if s.Policy.ApprovalWaitTimeout > 0 {
		return s.awaitAndConsume(ctx, dec, ap, actor, req.Action, req.Target, argsJSON, declared, effective, scopeOK)
	}
	return dec, nil
}

// WaitForApproval blocks until the approval with id leaves pending status,
// or until timeout or ctx expires.
func (s *Service) WaitForApproval(ctx context.Context, id string, timeout time.Duration) (model.Approval, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	waitCtx := ctx
	var cancel context.CancelFunc
	if timeout > 0 {
		waitCtx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	ch, unsub := s.Subscribe()
	defer unsub()

	ticker := time.NewTicker(s.pollInterval())
	defer ticker.Stop()

	for {
		cur, err := s.Store.GetApproval(id)
		if err != nil {
			return model.Approval{}, err
		}
		if cur.Status != model.ApprovalPending {
			return cur, nil
		}
		select {
		case <-waitCtx.Done():
			return cur, waitCtx.Err()
		case <-ch:
		case <-ticker.C:
		}
	}
}

func (s *Service) awaitAndConsume(
	ctx context.Context,
	dec Decision,
	ap model.Approval,
	actor, action, target, argsJSON string,
	declared, effective model.ActionTier,
	scopeOK bool,
) (Decision, error) {
	cur, err := s.WaitForApproval(ctx, ap.ID, s.Policy.ApprovalWaitTimeout)
	if err != nil {
		if ctx != nil && ctx.Err() != nil {
			return dec, ctx.Err()
		}
		// Approval wait timeout expired while still pending; return pending decision.
		return dec, nil
	}
	switch cur.Status {
	case model.ApprovalApproved:
		if err := s.Store.MarkApprovalExecuted(cur.ID); err != nil {
			s.audit(actor, action, target, argsJSON, declared, effective, cur.ID, scopeOK, "refused", err.Error())
			return dec, err
		}
		cur.Status = model.ApprovalExecuted
		dec.Pending = false
		dec.Allowed = true
		dec.Approval = &cur
		s.audit(actor, action, target, argsJSON, declared, effective, cur.ID, scopeOK, "allowed", "human approval consumed")
		return dec, nil
	default:
		dec.Pending = false
		dec.Allowed = false
		dec.Approval = &cur
		detail := fmt.Sprintf("status is %s", cur.Status)
		if cur.Status == model.ApprovalDenied {
			by := cur.DecidedBy
			if by == "" {
				by = "operator"
			}
			if cur.Reason != "" {
				detail = fmt.Sprintf("denied by %s: %s", by, cur.Reason)
			} else {
				detail = fmt.Sprintf("denied by %s", by)
			}
		}
		s.audit(actor, action, target, argsJSON, declared, effective, cur.ID, scopeOK, "denied", detail)
		return dec, fmt.Errorf("%w: %s", ErrApprovalNotApproved, detail)
	}
}

// Decide approves or denies a pending approval on behalf of a human operator
// and writes the decision to the append-only audit log.
func (s *Service) Decide(id, decidedBy string, approve bool, reason string) (model.Approval, error) {
	status := model.ApprovalDenied
	outcome := "denied"
	if approve {
		status = model.ApprovalApproved
		outcome = "approved"
	}
	if decidedBy == "" {
		decidedBy = "operator"
	}
	ap, err := s.Store.DecideApproval(id, status, decidedBy, reason, s.now())
	if err != nil {
		return model.Approval{}, err
	}
	s.notify()
	s.audit(decidedBy, ap.Action, ap.Target, ap.Args, ap.DeclaredTier, ap.EffectiveTier, ap.ID, true, outcome, reason)
	return ap, nil
}

// RecordOutcome appends the final result of an executed tool or step to the audit log.
func (s *Service) RecordOutcome(actor, tool, target, approvalID string, tier model.ActionTier, scopeOK bool, outcome, detail string) {
	if actor == "" {
		actor = "mcp-agent"
	}
	s.audit(actor, tool, target, "", tier, tier, approvalID, scopeOK, outcome, detail)
}

// GetApproval returns one approval by ID.
func (s *Service) GetApproval(id string) (model.Approval, error) {
	return s.Store.GetApproval(id)
}

// ListApprovals returns approvals filtered by status (empty for all).
func (s *Service) ListApprovals(status model.ApprovalStatus, limit int) ([]model.Approval, error) {
	return s.Store.ListApprovals(status, limit)
}

// PendingCount returns how many approvals are currently awaiting a decision.
func (s *Service) PendingCount() (int, error) {
	return s.Store.PendingApprovalCount()
}

// ListAudit returns the most recent audit log entries.
func (s *Service) ListAudit(limit int) ([]model.AuditEntry, error) {
	return s.Store.ListAudit(limit)
}

func (s *Service) audit(actor, tool, target, args string, declared, effective model.ActionTier, approvalID string, scopeOK bool, outcome, detail string) {
	if s.Store == nil {
		return
	}
	entry := &model.AuditEntry{
		Timestamp:     s.now(),
		Actor:         actor,
		Tool:          tool,
		Target:        target,
		Args:          args,
		DeclaredTier:  declared,
		EffectiveTier: effective,
		ApprovalID:    approvalID,
		ScopeOK:       scopeOK,
		Outcome:       outcome,
		Detail:        detail,
	}
	_ = s.Store.AppendAudit(entry)
}

func encodeArgs(args map[string]any) string {
	if len(args) == 0 {
		return "{}"
	}
	b, err := json.Marshal(args)
	if err != nil {
		return "{}"
	}
	return string(b)
}

func defaultReversibility(tier model.ActionTier) string {
	switch tier {
	case model.TierRead:
		return "read-only (no state change)"
	case model.TierActiveNonDestructive:
		return "non-destructive probe (no persistent change)"
	case model.TierSustainedRF:
		return "temporary RF disruption (stops immediately on cancel or timeout)"
	default:
		return "potentially non-reversible (review carefully before approving)"
	}
}

func newID(prefix string) string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return prefix + "-" + hex.EncodeToString(b[:])
}
