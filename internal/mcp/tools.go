// MCP tool definitions across the read, redteam (offensive verifier), and
// remediate (defensive mirror) namespaces.

package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/nuqs-org/nuqs/internal/approve"
	"github.com/nuqs-org/nuqs/internal/model"
	"github.com/nuqs-org/nuqs/internal/redteam"
	"github.com/nuqs-org/nuqs/internal/remediate"
	"github.com/nuqs-org/nuqs/internal/webscan"
)

func (s *Server) registerTools() {
	s.registerReadTools()
	s.registerScanTools()
	s.registerRedteamTools()
	s.registerRemediateTools()
}

func (s *Server) auditRead(tool, target string, args map[string]any) {
	if s.approve == nil {
		return
	}
	_, _ = s.approve.Authorize(approve.Request{
		Action:       tool,
		Target:       target,
		Args:         args,
		DeclaredTier: model.TierRead,
	})
}

func (s *Server) registerReadTools() {
	s.register(toolDef{
		ReadOnly: true,
		Tool: Tool{
			Name:        "read.list_scans",
			Description: "List saved Nuqs scans (newest first) with target scope, status, and finding counts.",
			InputSchema: objSchema(map[string]any{
				"limit": intProp("Maximum number of scans to return (default 20)."),
			}),
		},
		Handle: func(_ context.Context, raw json.RawMessage) (any, error) {
			var p struct {
				Limit int `json:"limit"`
			}
			if err := json.Unmarshal(raw, &p); err != nil {
				return nil, err
			}
			if p.Limit <= 0 {
				p.Limit = 20
			}
			s.auditRead("read.list_scans", "", map[string]any{"limit": p.Limit})
			runs, err := s.store.Runs(p.Limit)
			if err != nil {
				return nil, err
			}
			return map[string]any{"scans": runs, "count": len(runs)}, nil
		},
	})

	s.register(toolDef{
		ReadOnly: true,
		Tool: Tool{
			Name:        "read.get_scan",
			Description: "Get full metadata and summary counts for one saved Nuqs scan.",
			InputSchema: objSchema(map[string]any{
				"scan_id": intProp("Saved scan ID."),
			}, "scan_id"),
		},
		Handle: func(_ context.Context, raw json.RawMessage) (any, error) {
			var p struct {
				ScanID int64 `json:"scan_id"`
			}
			if err := json.Unmarshal(raw, &p); err != nil {
				return nil, err
			}
			s.auditRead("read.get_scan", fmt.Sprintf("scan:%d", p.ScanID), map[string]any{"scan_id": p.ScanID})
			r, err := s.store.Run(p.ScanID)
			if err != nil {
				return nil, err
			}
			hosts, findings, aps := 0, 0, 0
			if r.Report != nil {
				hosts = len(r.Report.Hosts)
				findings = len(r.Report.Findings)
				aps = len(r.Report.AccessPoints)
			}
			return map[string]any{
				"id":            r.ID,
				"name":          r.Name,
				"description":   r.Description,
				"kind":          r.Kind,
				"targets":       r.Targets,
				"status":        r.Status,
				"started":       r.Started,
				"finished":      r.Finished,
				"host_count":    hosts,
				"finding_count": findings,
				"wifi_ap_count": aps,
			}, nil
		},
	})

	s.register(toolDef{
		ReadOnly: true,
		Tool: Tool{
			Name:        "read.list_hosts",
			Description: "List discovered hosts and open services for a saved scan.",
			InputSchema: objSchema(map[string]any{
				"scan_id": intProp("Saved scan ID."),
			}, "scan_id"),
		},
		Handle: func(_ context.Context, raw json.RawMessage) (any, error) {
			var p struct {
				ScanID int64 `json:"scan_id"`
			}
			if err := json.Unmarshal(raw, &p); err != nil {
				return nil, err
			}
			s.auditRead("read.list_hosts", fmt.Sprintf("scan:%d", p.ScanID), map[string]any{"scan_id": p.ScanID})
			r, err := s.store.Run(p.ScanID)
			if err != nil {
				return nil, err
			}
			var hosts []model.Host
			if r.Report != nil {
				hosts = r.Report.Hosts
			}
			return map[string]any{"scan_id": r.ID, "hosts": hosts, "count": len(hosts)}, nil
		},
	})

	s.register(toolDef{
		ReadOnly: true,
		Tool: Tool{
			Name:        "read.get_host",
			Description: "Get one host's services, OS, installed packages, and findings from a saved scan.",
			InputSchema: objSchema(map[string]any{
				"scan_id": intProp("Saved scan ID."),
				"address": strProp("Host IP address or hostname."),
			}, "scan_id", "address"),
		},
		Handle: func(_ context.Context, raw json.RawMessage) (any, error) {
			var p struct {
				ScanID  int64  `json:"scan_id"`
				Address string `json:"address"`
			}
			if err := json.Unmarshal(raw, &p); err != nil {
				return nil, err
			}
			s.auditRead("read.get_host", p.Address, map[string]any{"scan_id": p.ScanID, "address": p.Address})
			r, err := s.store.Run(p.ScanID)
			if err != nil {
				return nil, err
			}
			if r.Report == nil {
				return nil, errors.New("scan has no report")
			}
			for _, h := range r.Report.Hosts {
				if strings.EqualFold(h.Address, p.Address) {
					var findings []model.Finding
					for _, f := range r.Report.Findings {
						if strings.EqualFold(f.Host, h.Address) {
							findings = append(findings, f)
						}
					}
					return map[string]any{"host": h, "findings": findings}, nil
				}
			}
			return nil, fmt.Errorf("host %q not found in scan %d", p.Address, p.ScanID)
		},
	})

	s.register(toolDef{
		ReadOnly: true,
		Tool: Tool{
			Name:        "read.list_findings",
			Description: "List findings for a saved scan, optionally filtered by severity, host, or exploitability verdict.",
			InputSchema: objSchema(map[string]any{
				"scan_id":        intProp("Saved scan ID."),
				"severity":       strProp("Optional severity filter: critical, high, medium, low, info."),
				"host":           strProp("Optional host filter."),
				"exploitability": strProp("Optional verdict filter: confirmed, blocked, exposed, false_positive, inconclusive."),
			}, "scan_id"),
		},
		Handle: func(_ context.Context, raw json.RawMessage) (any, error) {
			var p struct {
				ScanID         int64  `json:"scan_id"`
				Severity       string `json:"severity"`
				Host           string `json:"host"`
				Exploitability string `json:"exploitability"`
			}
			if err := json.Unmarshal(raw, &p); err != nil {
				return nil, err
			}
			s.auditRead("read.list_findings", fmt.Sprintf("scan:%d", p.ScanID), map[string]any{"scan_id": p.ScanID})
			r, err := s.store.Run(p.ScanID)
			if err != nil {
				return nil, err
			}
			var out []model.Finding
			if r.Report != nil {
				for _, f := range r.Report.Findings {
					if p.Severity != "" && !strings.EqualFold(f.Severity.String(), p.Severity) {
						continue
					}
					if p.Host != "" && !strings.EqualFold(f.Host, p.Host) {
						continue
					}
					if p.Exploitability != "" && !strings.EqualFold(string(f.Exploitability), p.Exploitability) {
						continue
					}
					out = append(out, f)
				}
			}
			return map[string]any{"scan_id": r.ID, "findings": out, "count": len(out)}, nil
		},
	})

	s.register(toolDef{
		ReadOnly: true,
		Tool: Tool{
			Name:        "read.get_finding",
			Description: "Get one finding plus its recorded verification attempts and verdicts.",
			InputSchema: objSchema(map[string]any{
				"scan_id":    intProp("Saved scan ID."),
				"finding_id": strProp("Stable finding ID (check_id|host|port/proto)."),
			}, "scan_id", "finding_id"),
		},
		Handle: func(_ context.Context, raw json.RawMessage) (any, error) {
			var p struct {
				ScanID    int64  `json:"scan_id"`
				FindingID string `json:"finding_id"`
			}
			if err := json.Unmarshal(raw, &p); err != nil {
				return nil, err
			}
			s.auditRead("read.get_finding", p.FindingID, map[string]any{"scan_id": p.ScanID, "finding_id": p.FindingID})
			r, err := s.store.Run(p.ScanID)
			if err != nil {
				return nil, err
			}
			if r.Report == nil {
				return nil, errors.New("scan has no report")
			}
			for _, f := range r.Report.Findings {
				if f.ID == p.FindingID {
					allAtts, _ := s.store.ListAttempts(p.ScanID)
					var atts []model.Attempt
					for _, a := range allAtts {
						if a.FindingID == f.ID {
							atts = append(atts, a)
						}
					}
					allVerdicts, _ := s.store.ListVerdicts(p.ScanID)
					var verdicts []model.Verdict
					for _, v := range allVerdicts {
						if v.FindingID == f.ID {
							verdicts = append(verdicts, v)
						}
					}
					return map[string]any{"finding": f, "attempts": atts, "verdicts": verdicts}, nil
				}
			}
			return nil, fmt.Errorf("finding %q not found in scan %d", p.FindingID, p.ScanID)
		},
	})

	s.register(toolDef{
		ReadOnly: true,
		Tool: Tool{
			Name:        "read.list_wifi_aps",
			Description: "List saved Wi-Fi access points from a Wi-Fi scan with their PMF status and deauth verdict.",
			InputSchema: objSchema(map[string]any{
				"scan_id": intProp("Saved Wi-Fi scan ID."),
			}, "scan_id"),
		},
		Handle: func(_ context.Context, raw json.RawMessage) (any, error) {
			var p struct {
				ScanID int64 `json:"scan_id"`
			}
			if err := json.Unmarshal(raw, &p); err != nil {
				return nil, err
			}
			s.auditRead("read.list_wifi_aps", fmt.Sprintf("scan:%d", p.ScanID), map[string]any{"scan_id": p.ScanID})
			r, err := s.store.Run(p.ScanID)
			if err != nil {
				return nil, err
			}
			type apView struct {
				model.AccessPoint
				Key           string `json:"key"`
				DeauthVerdict string `json:"deauth_verdict"`
			}
			var aps []apView
			if r.Report != nil {
				for _, ap := range r.Report.AccessPoints {
					aps = append(aps, apView{AccessPoint: ap, Key: ap.Key(), DeauthVerdict: ap.Deauth()})
				}
			}
			return map[string]any{"scan_id": r.ID, "access_points": aps, "count": len(aps)}, nil
		},
	})

	s.register(toolDef{
		ReadOnly: true,
		Tool: Tool{
			Name:        "read.list_web_targets",
			Description: "List web servers (HTTP/HTTPS URLs, hosts, and ports) discovered in a saved scan that can be tested with web app scan tools.",
			InputSchema: objSchema(map[string]any{
				"scan_id": intProp("Saved scan ID."),
			}, "scan_id"),
		},
		Handle: func(_ context.Context, raw json.RawMessage) (any, error) {
			var p struct {
				ScanID int64 `json:"scan_id"`
			}
			if err := json.Unmarshal(raw, &p); err != nil {
				return nil, err
			}
			s.auditRead("read.list_web_targets", fmt.Sprintf("scan:%d", p.ScanID), map[string]any{"scan_id": p.ScanID})
			r, err := s.store.Run(p.ScanID)
			if err != nil {
				return nil, err
			}
			var targets []webscan.Target
			if r.Report != nil {
				targets = webscan.Targets(r.Report.Hosts, r.Targets)
			}
			return map[string]any{"scan_id": r.ID, "targets": targets, "count": len(targets)}, nil
		},
	})

	s.register(toolDef{
		ReadOnly: true,
		Tool: Tool{
			Name:        "read.get_approval",
			Description: "Check (or block waiting for) the decision (pending, approved, denied, executed) of a human approval request.",
			InputSchema: objSchema(map[string]any{
				"approval_id": strProp("Approval ID returned by a gated tool call."),
				"wait":        boolProp("When true, block until a human approves or denies the request (or timeout)."),
			}, "approval_id"),
		},
		Handle: func(ctx context.Context, raw json.RawMessage) (any, error) {
			var p struct {
				ApprovalID string `json:"approval_id"`
				Wait       bool   `json:"wait"`
			}
			if err := json.Unmarshal(raw, &p); err != nil {
				return nil, err
			}
			s.auditRead("read.get_approval", p.ApprovalID, map[string]any{"approval_id": p.ApprovalID, "wait": p.Wait})
			if p.Wait {
				ap, err := s.approve.WaitForApproval(ctx, p.ApprovalID, s.approve.Policy.ApprovalWaitTimeout)
				if err != nil && ctx.Err() != nil {
					return nil, err
				}
				return ap, nil
			}
			return s.approve.GetApproval(p.ApprovalID)
		},
	})

	s.register(toolDef{
		ReadOnly: true,
		Tool: Tool{
			Name:        "read.list_audit",
			Description: "Read recent entries from the append-only MCP audit log.",
			InputSchema: objSchema(map[string]any{
				"limit": intProp("Maximum number of audit entries to return (default 50)."),
			}),
		},
		Handle: func(_ context.Context, raw json.RawMessage) (any, error) {
			var p struct {
				Limit int `json:"limit"`
			}
			if err := json.Unmarshal(raw, &p); err != nil {
				return nil, err
			}
			if p.Limit <= 0 {
				p.Limit = 50
			}
			entries, err := s.approve.ListAudit(p.Limit)
			if err != nil {
				return nil, err
			}
			return map[string]any{"entries": entries, "count": len(entries)}, nil
		},
	})
}

func (s *Server) registerRedteamTools() {
	if s.redteam == nil {
		return
	}

	s.register(toolDef{
		ReadOnly: true,
		Tool: Tool{
			Name:        "redteam.list_techniques",
			Description: "List built-in non-destructive Nuqs checks available for offensive finding verification.",
			InputSchema: objSchema(map[string]any{}),
		},
		Handle: func(_ context.Context, _ json.RawMessage) (any, error) {
			s.auditRead("redteam.list_techniques", "", nil)
			techs := s.redteam.ListTechniques()
			return map[string]any{"techniques": techs, "count": len(techs)}, nil
		},
	})

	s.register(toolDef{
		ReadOnly: false,
		Tool: Tool{
			Name:        "redteam.submit_plan",
			Description: "Submit a verification plan for Go scope/tier validation and human review before executing higher-tier steps.",
			InputSchema: objSchema(map[string]any{
				"scan_id":     intProp("Saved scan ID."),
				"finding_id":  strProp("Optional finding ID targeted by the plan."),
				"summary":     strProp("Plain-language summary of the verification plan."),
				"steps":       map[string]any{"type": "array", "description": "Planned verification steps (action, target, declared_tier, payload, rf)."},
				"approval_id": strProp("Optional approved plan approval ID."),
			}, "scan_id", "steps"),
		},
		Handle: func(ctx context.Context, raw json.RawMessage) (any, error) {
			var req redteam.PlanRequest
			if err := json.Unmarshal(raw, &req); err != nil {
				return nil, err
			}
			return s.redteam.SubmitPlanContext(ctx, req)
		},
	})

	s.register(toolDef{
		ReadOnly: false,
		Tool: Tool{
			Name:        "redteam.verify_finding",
			Description: "Run a built-in non-destructive Nuqs check against an in-scope finding to produce evidence and a verdict.",
			InputSchema: objSchema(map[string]any{
				"scan_id":     intProp("Saved scan ID."),
				"finding_id":  strProp("Finding ID to verify."),
				"technique":   strProp("Optional built-in technique ID (e.g. check:redis-no-auth)."),
				"approval_id": strProp("Optional approval ID if active approval is required by policy."),
			}, "scan_id", "finding_id"),
		},
		Handle: func(ctx context.Context, raw json.RawMessage) (any, error) {
			var req redteam.VerifyRequest
			if err := json.Unmarshal(raw, &req); err != nil {
				return nil, err
			}
			return s.redteam.VerifyFinding(ctx, req)
		},
	})

	s.register(toolDef{
		ReadOnly: false,
		Tool: Tool{
			Name:        "redteam.record_verdict",
			Description: "Record an exploitability verdict (confirmed, blocked, exposed, false_positive, inconclusive) with evidence and update finding confidence/severity.",
			InputSchema: objSchema(map[string]any{
				"scan_id":         intProp("Saved scan ID."),
				"finding_id":      strProp("Finding ID."),
				"attempt_id":      strProp("Optional attempt ID supporting this verdict."),
				"verdict":         strProp("Verdict: confirmed, blocked, exposed, false_positive, or inconclusive."),
				"reason":          strProp("Why this verdict was reached."),
				"evidence":        strProp("Summary of observed evidence."),
				"easier_than_cve": boolProp("Set true when exploitation is easier than the CVE suggests."),
			}, "scan_id", "finding_id", "verdict", "reason"),
		},
		Handle: func(_ context.Context, raw json.RawMessage) (any, error) {
			var req redteam.VerdictRequest
			if err := json.Unmarshal(raw, &req); err != nil {
				return nil, err
			}
			return s.redteam.RecordVerdict(req)
		},
	})

	s.register(toolDef{
		ReadOnly: false,
		Tool: Tool{
			Name:        "redteam.run_step",
			Description: "Execute one human-gated verification step after plan submission. Refused unless --allow-destructive is enabled and a human approves the step. Live PoC actions: redis_inspect (INFO server, DBSIZE, KEYS *), redis_canary (reversible SET/GET/DEL on nuqs:poc:<ts>), redis_command (runs the human-approved Redis command in payload).",
			InputSchema: objSchema(map[string]any{
				"scan_id":       intProp("Saved scan ID."),
				"finding_id":    strProp("Optional finding ID."),
				"plan_id":       strProp("Plan attempt ID from redteam.submit_plan."),
				"action":        strProp("Step action name: redis_inspect, redis_canary, or redis_command."),
				"target":        strProp("In-scope target host:port (e.g. 127.0.0.1:16379)."),
				"payload":       strProp("Optional payload (for redis_command: Redis command string, e.g. 'INFO server', 'SET foo bar', 'GET foo')."),
				"declared_tier": strProp("Agent-declared tier (Go classifies independently; stricter wins)."),
				"reversibility": strProp("Reversibility description for the human reviewer."),
				"approval_id":   strProp("Single-use approval ID after human approval."),
			}, "scan_id", "plan_id", "action", "target"),
		},
		Handle: func(ctx context.Context, raw json.RawMessage) (any, error) {
			var req redteam.StepRequest
			if err := json.Unmarshal(raw, &req); err != nil {
				return nil, err
			}
			return s.redteam.RunGatedStep(ctx, req)
		},
	})

	s.register(toolDef{
		ReadOnly: false,
		Tool: Tool{
			Name:        "redteam.start_rf_check",
			Description: "Start a bounded, human-gated RF verification scoped strictly to one non-PMF-required BSSID from a saved Wi-Fi scan (Linux only, requires --allow-destructive). After human approval it transmits real 802.11 deauth frames when the server was started with --rf-iface; otherwise it dry-runs. When the server manages monitor mode, one approved check switches the radio to monitor on the AP's channel, transmits, then restores normal Wi-Fi automatically. Stop any time with redteam.stop_rf_check.",
			InputSchema: objSchema(map[string]any{
				"scan_id":          intProp("Saved Wi-Fi scan ID."),
				"bssid":            strProp("Target AP BSSID present in the saved Wi-Fi scan."),
				"duration_seconds": intProp("Bounded duration in seconds (1 to 60)."),
				"client":           strProp("Optional client MAC to deauth; omit to broadcast to every client on the AP."),
				"approval_id":      strProp("Single-use human approval ID."),
			}, "scan_id", "bssid", "duration_seconds"),
		},
		Handle: func(ctx context.Context, raw json.RawMessage) (any, error) {
			var req redteam.RFRequest
			if err := json.Unmarshal(raw, &req); err != nil {
				return nil, err
			}
			return s.redteam.StartRFCheck(ctx, req)
		},
	})

	s.register(toolDef{
		ReadOnly: false,
		Tool: Tool{
			Name:        "redteam.stop_rf_check",
			Description: "Immediately stop an active bounded RF check by attempt ID.",
			InputSchema: objSchema(map[string]any{
				"attempt_id": strProp("Active RF attempt ID."),
			}, "attempt_id"),
		},
		Handle: func(_ context.Context, raw json.RawMessage) (any, error) {
			var p struct {
				AttemptID string `json:"attempt_id"`
			}
			if err := json.Unmarshal(raw, &p); err != nil {
				return nil, err
			}
			if err := s.redteam.StopRFCheck(p.AttemptID, "mcp-agent"); err != nil {
				return nil, err
			}
			return map[string]any{"stopped": true, "attempt_id": p.AttemptID}, nil
		},
	})

	s.register(toolDef{
		ReadOnly: false,
		Tool: Tool{
			Name:        "redteam.run_web_tests",
			Description: "Run Nuqs web app tests (Nuclei safe templates; optionally Katana+Nuclei DAST fuzzing and/or OWASP ZAP active scan) against web servers discovered in a saved scan. Fuzz and ZAP are classified as destructive and require --allow-destructive plus human approval.",
			InputSchema: objSchema(map[string]any{
				"scan_id":     intProp("Saved scan ID."),
				"target":      strProp("Optional host, host:port, or URL from the scan to restrict testing to (omit to test all discovered web servers in the scan)."),
				"fuzz":        boolProp("Crawl with Katana and fuzz discovered links with Nuclei DAST templates (destructive; requires approval)."),
				"zap":         boolProp("Run OWASP ZAP crawl and active scan in Docker (destructive; requires approval)."),
				"approval_id": strProp("Optional single-use human approval ID."),
			}, "scan_id"),
		},
		Handle: func(ctx context.Context, raw json.RawMessage) (any, error) {
			var req redteam.WebTestsRequest
			if err := json.Unmarshal(raw, &req); err != nil {
				return nil, err
			}
			return s.redteam.RunWebTests(ctx, req)
		},
	})

	s.register(toolDef{
		ReadOnly: true,
		Tool: Tool{
			Name:        "redteam.get_report",
			Description: "Build the verification and pen-test report (findings, attempts, evidence, verdicts, remediations) for a scan.",
			InputSchema: objSchema(map[string]any{
				"scan_id": intProp("Saved scan ID."),
			}, "scan_id"),
		},
		Handle: func(_ context.Context, raw json.RawMessage) (any, error) {
			var p struct {
				ScanID int64 `json:"scan_id"`
			}
			if err := json.Unmarshal(raw, &p); err != nil {
				return nil, err
			}
			s.auditRead("redteam.get_report", fmt.Sprintf("scan:%d", p.ScanID), map[string]any{"scan_id": p.ScanID})
			return s.redteam.BuildReport(p.ScanID)
		},
	})
}

func (s *Server) registerRemediateTools() {
	if s.remediate == nil {
		return
	}

	s.register(toolDef{
		ReadOnly: true,
		Tool: Tool{
			Name:        "remediate.propose_plan",
			Description: "Propose a defensive remediation plan with rollback notes for a finding or By-fix group (read-only planning).",
			InputSchema: objSchema(map[string]any{
				"scan_id":        intProp("Saved scan ID."),
				"finding_id":     strProp("Finding ID to remediate (provide finding_id or fix_group)."),
				"fix_group":      strProp("By-fix remediation group or check ID."),
				"title":          strProp("Optional remediation plan title."),
				"actions":        map[string]any{"type": "array", "description": "Optional structured actions (kind, description, command, reversible, rollback)."},
				"rollback_notes": strProp("Optional explicit rollback instructions."),
			}, "scan_id"),
		},
		Handle: func(_ context.Context, raw json.RawMessage) (any, error) {
			var req remediate.ProposeRequest
			if err := json.Unmarshal(raw, &req); err != nil {
				return nil, err
			}
			return s.remediate.ProposePlan(req)
		},
	})

	s.register(toolDef{
		ReadOnly: false,
		Tool: Tool{
			Name:        "remediate.apply_plan",
			Description: "Apply a proposed remediation plan after human approval (requires --allow-apply or --allow-destructive). Once approved, each action's command runs on the local host in order, stopping at the first failure; without either flag it dry-runs.",
			InputSchema: objSchema(map[string]any{
				"plan_id":     strProp("Remediation plan ID from remediate.propose_plan."),
				"approval_id": strProp("Single-use approval ID after human approval."),
			}, "plan_id"),
		},
		Handle: func(ctx context.Context, raw json.RawMessage) (any, error) {
			var req remediate.ApplyRequest
			if err := json.Unmarshal(raw, &req); err != nil {
				return nil, err
			}
			return s.remediate.ApplyPlan(ctx, req)
		},
	})

	s.register(toolDef{
		ReadOnly: false,
		Tool: Tool{
			Name:        "remediate.verify_fix",
			Description: "Re-run the relevant Nuqs built-in check(s) for a remediation plan to verify the vulnerability is fixed.",
			InputSchema: objSchema(map[string]any{
				"plan_id":     strProp("Remediation plan ID."),
				"approval_id": strProp("Optional approval ID if active approval is enabled."),
			}, "plan_id"),
		},
		Handle: func(ctx context.Context, raw json.RawMessage) (any, error) {
			var req remediate.VerifyRequest
			if err := json.Unmarshal(raw, &req); err != nil {
				return nil, err
			}
			return s.remediate.VerifyFix(ctx, req)
		},
	})

	s.register(toolDef{
		ReadOnly: true,
		Tool: Tool{
			Name:        "remediate.list_plans",
			Description: "List saved remediation plans and verification outcomes for a scan.",
			InputSchema: objSchema(map[string]any{
				"scan_id": intProp("Saved scan ID."),
			}, "scan_id"),
		},
		Handle: func(_ context.Context, raw json.RawMessage) (any, error) {
			var p struct {
				ScanID int64 `json:"scan_id"`
			}
			if err := json.Unmarshal(raw, &p); err != nil {
				return nil, err
			}
			s.auditRead("remediate.list_plans", fmt.Sprintf("scan:%d", p.ScanID), map[string]any{"scan_id": p.ScanID})
			plans, err := s.remediate.ListPlans(p.ScanID)
			if err != nil {
				return nil, err
			}
			return map[string]any{"scan_id": p.ScanID, "plans": plans, "count": len(plans)}, nil
		},
	})
}

func objSchema(props map[string]any, required ...string) map[string]any {
	s := map[string]any{
		"type":       "object",
		"properties": props,
	}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

func strProp(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}

func intProp(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}

func boolProp(desc string) map[string]any {
	return map[string]any{"type": "boolean", "description": desc}
}
