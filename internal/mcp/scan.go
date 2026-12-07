// Human-gated scan.* tools: start a network or Wi-Fi scan and save it.

package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/nuqs-org/nuqs/internal/approve"
	"github.com/nuqs-org/nuqs/internal/model"
)

// ScanParams asks the host to run one scan. The agent never supplies SSH
// credentials or lifts the large-scan address cap; those stay with the
// operator's CLI, so the MCP surface can't quietly widen a scan's reach.
type ScanParams struct {
	Target    string `json:"target"`
	Ports     string `json:"ports"`
	Discovery string `json:"discovery"`
	UDP       bool   `json:"udp"`
	PingOnly  bool   `json:"ping_only"`
	Web       bool   `json:"web"`
	WebFuzz   bool   `json:"web_fuzz"`
	WebZAP    bool   `json:"web_zap"`
	WiFi      bool   `json:"wifi"`
	SSIDs     string `json:"ssids"`
}

// ScanResult summarizes the scan that was run and saved.
type ScanResult struct {
	ScanID   int64  `json:"scan_id"`
	Status   string `json:"status"`
	Hosts    int    `json:"host_count"`
	Findings int    `json:"finding_count"`
	APs      int    `json:"wifi_ap_count"`
	Summary  string `json:"summary"`
}

// Scanner runs a scan on the host and saves it to the store, returning the new
// scan's summary. The CLI wires an implementation that reuses the same scanner
// and store as "nuqs scan"; nil leaves the scan.* tools unregistered.
type Scanner interface {
	Scan(ctx context.Context, p ScanParams) (ScanResult, error)
}

func (s *Server) registerScanTools() {
	if s.scanner == nil {
		return
	}

	s.register(toolDef{
		ReadOnly: false,
		Tool: Tool{
			Name:        "scan.start",
			Description: "Run a network scan against a target and save it. Sends active probes to the target, so a human approves the exact target scope before anything runs; the approval names the target. The saved scan then feeds read.*, redteam.* and remediate.*. SSH logins and the large-scan override stay on the operator's CLI.",
			InputSchema: objSchema(map[string]any{
				"target":      strProp("Target to scan: an IP (127.0.0.1), CIDR (192.168.1.0/24), range (192.168.1.1-20), or hostname."),
				"ports":       strProp("Optional ports, like \"22,80,443\" or \"1-1000\" (default: Nmap's top 1000)."),
				"discovery":   strProp("Optional host discovery: auto, icmp, arp, tcp, or off."),
				"udp":         boolProp("Also scan the common UDP ports (needs root on the host)."),
				"ping_only":   boolProp("Only find which hosts are up; don't scan their ports."),
				"web":         boolProp("Also test discovered web servers with Nuclei's safe templates."),
				"web_fuzz":    boolProp("Also crawl with Katana and fuzz links with Nuclei DAST templates (destructive; requires --allow-destructive)."),
				"web_zap":     boolProp("Also run OWASP ZAP crawl and active scan in Docker (destructive; requires --allow-destructive)."),
				"approval_id": strProp("Single-use approval ID returned after a human approves the target scope."),
			}, "target"),
		},
		Handle: func(ctx context.Context, raw json.RawMessage) (any, error) {
			var p struct {
				ScanParams
				ApprovalID string `json:"approval_id"`
			}
			if err := json.Unmarshal(raw, &p); err != nil {
				return nil, err
			}
			p.WiFi = false
			return s.runGatedScan(ctx, p.ScanParams, p.ApprovalID)
		},
	})

	s.register(toolDef{
		ReadOnly: false,
		Tool: Tool{
			Name:        "scan.wifi",
			Description: "Scan the Wi-Fi networks this host hears and save each AP's PMF status and deauth verdict as a Wi-Fi scan. Listens only, sends no frames, but a human approves it first. The saved scan is what redteam.start_rf_check scopes a deauth against.",
			InputSchema: objSchema(map[string]any{
				"ssids":       strProp("Optional network names or BSSIDs to check, comma-separated (default: the network this host is on)."),
				"approval_id": strProp("Single-use approval ID returned after human approval."),
			}),
		},
		Handle: func(ctx context.Context, raw json.RawMessage) (any, error) {
			var p struct {
				SSIDs      string `json:"ssids"`
				ApprovalID string `json:"approval_id"`
			}
			if err := json.Unmarshal(raw, &p); err != nil {
				return nil, err
			}
			return s.runGatedScan(ctx, ScanParams{WiFi: true, SSIDs: p.SSIDs}, p.ApprovalID)
		},
	})
}

// runGatedScan requires a human approval that names the target scope, then runs
// and saves the scan. Scanning picks its own targets, so unlike the read/verify
// tools there is no prior saved scan to anchor scope on: the approval is that
// anchor, and it is always required (ForceApproval), audited, and blocked in
// read-only mode.
func (s *Server) runGatedScan(ctx context.Context, p ScanParams, approvalID string) (any, error) {
	if s.scanner == nil {
		return nil, errors.New("scanning is not enabled on this server")
	}
	action := "scan.start"
	target := strings.TrimSpace(p.Target)
	if p.WiFi {
		action = "scan.wifi"
		target = strings.TrimSpace(p.SSIDs)
		if target == "" {
			target = "(connected Wi-Fi network)"
		}
	} else if target == "" {
		return nil, errors.New("target is required")
	}

	dec, err := s.approve.AuthorizeContext(ctx, approve.Request{
		Action:        action,
		Target:        target,
		Args:          map[string]any{"target": target, "ports": p.Ports, "discovery": p.Discovery, "udp": p.UDP, "ping_only": p.PingOnly, "web": p.Web, "web_fuzz": p.WebFuzz, "web_zap": p.WebZAP, "wifi": p.WiFi},
		DeclaredTier:  model.TierActiveNonDestructive,
		Reversibility: "active scan: sends probes to the target (Wi-Fi scan listens only); makes no changes",
		ForceApproval: true,
		ApprovalID:    approvalID,
	})
	if err != nil {
		return nil, err
	}
	if dec.Pending {
		return map[string]any{"pending": true, "approval": dec.Approval}, nil
	}

	var apID string
	if dec.Approval != nil {
		apID = dec.Approval.ID
	}
	res, err := s.scanner.Scan(ctx, p)
	if err != nil {
		s.approve.RecordOutcome("mcp-agent", action, target, apID, model.TierActiveNonDestructive, true, "failed", err.Error())
		return nil, err
	}
	s.approve.RecordOutcome("mcp-agent", action, target, apID, model.TierActiveNonDestructive, true, "executed", res.Summary)
	return res, nil
}
