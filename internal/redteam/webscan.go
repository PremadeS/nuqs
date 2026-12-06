// Web application test execution (Nuclei, Katana DAST fuzzing, and OWASP ZAP)
// scoped strictly to web servers discovered in a saved Nuqs scan.

package redteam

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/nuqs-org/nuqs/internal/approve"
	"github.com/nuqs-org/nuqs/internal/engine"
	"github.com/nuqs-org/nuqs/internal/model"
	"github.com/nuqs-org/nuqs/internal/webscan"
)

// WebTestsRequest runs Nuqs's web application tests (Nuclei safe templates,
// optional Katana+Nuclei DAST fuzzing, and optional OWASP ZAP active scan)
// against web servers found in a saved scan.
type WebTestsRequest struct {
	ScanID      int64  `json:"scan_id"`
	Target      string `json:"target,omitempty"` // optional host, host:port, or URL from the scan
	Fuzz        bool   `json:"fuzz,omitempty"`   // crawl with Katana + Nuclei DAST fuzzing
	ZAP         bool   `json:"zap,omitempty"`    // OWASP ZAP crawl + active scan in Docker
	RequestedBy string `json:"requested_by,omitempty"`
	ApprovalID  string `json:"approval_id,omitempty"`
}

// WebTestsOutcome returns either a pending approval or the web test results.
type WebTestsOutcome struct {
	Pending  bool                `json:"pending,omitempty"`
	Approval *model.Approval     `json:"approval,omitempty"`
	Attempt  *model.Attempt      `json:"attempt,omitempty"`
	Targets  []webscan.Target    `json:"targets,omitempty"`
	Findings []webscan.Found     `json:"findings,omitempty"`
	Errors   []engine.CheckError `json:"errors,omitempty"`
}

// RunWebTests validates scope against the saved scan's discovered web servers,
// enforces tier classification and human approval (fuzz/ZAP are TierDestructive),
// runs webscan.Scanner, and persists the attempt and evidence.
func (s *Service) RunWebTests(ctx context.Context, req WebTestsRequest) (WebTestsOutcome, error) {
	if req.ScanID <= 0 {
		return WebTestsOutcome{}, errors.New("scan_id is required")
	}
	run, err := s.Store.Run(req.ScanID)
	if err != nil {
		return WebTestsOutcome{}, fmt.Errorf("load scan %d: %w", req.ScanID, err)
	}
	if run.Report == nil {
		return WebTestsOutcome{}, errors.New("scan has no report")
	}

	allTargets := webscan.Targets(run.Report.Hosts, run.Targets)
	if len(allTargets) == 0 {
		return WebTestsOutcome{}, errors.New("no web servers were discovered in this scan")
	}

	scopedHosts, matchedTargets, err := filterWebTargets(run.Report.Hosts, allTargets, req.Target)
	if err != nil {
		return WebTestsOutcome{}, err
	}

	targetURLs := make([]string, 0, len(matchedTargets))
	for _, t := range matchedTargets {
		targetURLs = append(targetURLs, t.URL)
	}

	declared := model.TierActiveNonDestructive
	rev := "safe Nuclei templates only (no destructive payloads)"
	var modes []string
	modes = append(modes, "nuclei")
	if req.Fuzz {
		declared = model.TierDestructive
		modes = append(modes, "katana+fuzz")
	}
	if req.ZAP {
		declared = model.TierDestructive
		modes = append(modes, "zap")
	}
	if req.Fuzz || req.ZAP {
		rev = "active web attack payloads (" + strings.Join(modes, ", ") + "); may trigger alerts or modify app state"
	}

	authTarget := matchedTargets[0].Host
	if req.Target != "" {
		authTarget = matchedTargets[0].Host
	}

	dec, err := s.Approve.AuthorizeContext(ctx, approve.Request{
		ScanID:        run.ID,
		Action:        "redteam.run_web_tests",
		Target:        authTarget,
		Args:          map[string]any{"targets": targetURLs, "fuzz": req.Fuzz, "zap": req.ZAP},
		DeclaredTier:  declared,
		Reversibility: rev,
		RequestedBy:   req.RequestedBy,
		ApprovalID:    req.ApprovalID,
	})
	if err != nil {
		return WebTestsOutcome{}, err
	}
	if dec.Pending {
		return WebTestsOutcome{Pending: true, Approval: dec.Approval, Targets: matchedTargets}, nil
	}

	started := s.now()
	scanner := webscan.Scanner{
		Runner:  s.WebRunner,
		Options: webscan.Options{Fuzz: req.Fuzz, ZAP: req.ZAP},
	}
	res := scanner.Run(ctx, scopedHosts, run.Targets)
	finished := s.now()

	attID := newID("att")
	var approvalID string
	if dec.Approval != nil {
		approvalID = dec.Approval.ID
	}

	summary := fmt.Sprintf("web tests (%s) on %d target(s): %d finding(s), %d error(s)",
		strings.Join(modes, "+"), len(matchedTargets), len(res.Findings), len(res.Errors))
	status := "completed"
	outcome := "completed"
	if len(res.Findings) == 0 && len(res.Errors) > 0 {
		status = "completed_with_errors"
		outcome = "errors"
	}

	var ev []model.Evidence
	for _, f := range res.Findings {
		ev = append(ev, model.Evidence{
			Kind:       "webscan_finding",
			Label:      fmt.Sprintf("[%s] %s (%s:%d)", f.Severity, f.Title, f.Host, f.Port),
			Content:    f.Evidence,
			CapturedAt: finished,
		})
	}
	for _, e := range res.Errors {
		ev = append(ev, model.Evidence{
			Kind:       "webscan_error",
			Label:      e.CheckID,
			Content:    e.Error,
			CapturedAt: finished,
		})
	}

	att := model.Attempt{
		ID:         attID,
		ScanID:     run.ID,
		Kind:       "webscan",
		Technique:  "webscan:" + strings.Join(modes, "+"),
		Target:     strings.Join(targetURLs, ", "),
		Status:     status,
		Summary:    summary,
		ApprovalID: approvalID,
		Steps: []model.Step{
			{
				AttemptID:  attID,
				Seq:        1,
				Action:     "redteam.run_web_tests",
				Target:     strings.Join(targetURLs, ", "),
				Tier:       dec.EffectiveTier,
				Payload:    fmt.Sprintf("modes=%s targets=%s", strings.Join(modes, "+"), strings.Join(targetURLs, ",")),
				Response:   summary,
				Outcome:    outcome,
				Confidence: model.Confirmed,
				ApprovalID: approvalID,
				Evidence:   ev,
				StartedAt:  started,
				FinishedAt: finished,
			},
		},
		CreatedAt:  started,
		FinishedAt: finished,
	}
	if err := s.Store.SaveAttempt(att); err != nil {
		return WebTestsOutcome{}, err
	}
	s.Approve.RecordOutcome(req.RequestedBy, "redteam.run_web_tests", authTarget, approvalID, dec.EffectiveTier, true, status, summary)

	return WebTestsOutcome{
		Attempt:  &att,
		Targets:  matchedTargets,
		Findings: res.Findings,
		Errors:   res.Errors,
	}, nil
}

func filterWebTargets(hosts []model.Host, all []webscan.Target, want string) ([]model.Host, []webscan.Target, error) {
	w := strings.TrimSpace(want)
	if w == "" {
		return hosts, all, nil
	}
	wTrim := strings.TrimRight(w, "/")
	var matched []webscan.Target
	allowedPorts := map[string]map[int]bool{}
	for _, t := range all {
		hostPort := net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
		if strings.EqualFold(t.URL, wTrim) || strings.EqualFold(t.Host, w) || strings.EqualFold(hostPort, w) {
			matched = append(matched, t)
			k := strings.ToLower(t.Host)
			if allowedPorts[k] == nil {
				allowedPorts[k] = map[int]bool{}
			}
			allowedPorts[k][t.Port] = true
		}
	}
	if len(matched) == 0 {
		return nil, nil, fmt.Errorf("%w: %q is not a web server discovered in this scan", approve.ErrOutOfScope, w)
	}
	var scoped []model.Host
	for _, h := range hosts {
		ports := allowedPorts[strings.ToLower(h.Address)]
		if len(ports) == 0 {
			continue
		}
		cp := h
		cp.Services = nil
		for _, svc := range h.Services {
			if ports[svc.Port] {
				cp.Services = append(cp.Services, svc)
			}
		}
		if len(cp.Services) > 0 {
			scoped = append(scoped, cp)
		}
	}
	return scoped, matched, nil
}
