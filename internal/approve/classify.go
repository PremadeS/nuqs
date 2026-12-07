// Package approve enforces Nuqs's MCP safety rules in Go: independent action
// tier classification, target and Wi-Fi BSSID scope re-checks, human-in-the-loop
// approval queueing, and mandatory append-only audit logging.
//
// Core invariant: the model decides what to do; Go decides whether it is
// allowed. No argument passed by an agent can downgrade a tier, bypass a human
// gate, disable auditing, or widen scan scope.
package approve

import (
	"strings"

	"github.com/nuqs-org/nuqs/internal/model"
)

// Classify independently determines the minimum ActionTier for an action and
// its arguments without trusting the caller's self-reported tier.
// Unknown actions fail closed to TierDestructive.
func Classify(action string, args map[string]any) model.ActionTier {
	a := strings.ToLower(strings.TrimSpace(action))

	// Emergency stop for an active RF run must never be blocked behind a
	// destructive gate.
	if a == "redteam.stop_rf_check" {
		return model.TierActiveNonDestructive
	}

	// Check explicit argument escalation signals first.
	tier := classifyName(a)
	if args != nil {
		if b, ok := args["rf"].(bool); ok && b {
			tier = model.StricterTier(tier, model.TierSustainedRF)
		}
		if b, ok := args["sustained"].(bool); ok && b {
			tier = model.StricterTier(tier, model.TierSustainedRF)
		}
		if b, ok := args["destructive"].(bool); ok && b {
			tier = model.StricterTier(tier, model.TierDestructive)
		}
		if b, ok := args["fuzz"].(bool); ok && b {
			tier = model.StricterTier(tier, model.TierDestructive)
		}
		if b, ok := args["zap"].(bool); ok && b {
			tier = model.StricterTier(tier, model.TierDestructive)
		}
		if b, ok := args["web_fuzz"].(bool); ok && b {
			tier = model.StricterTier(tier, model.TierDestructive)
		}
		if b, ok := args["web_zap"].(bool); ok && b {
			tier = model.StricterTier(tier, model.TierDestructive)
		}
		if rawMode, ok := args["mode"].(string); ok {
			m := strings.ToLower(strings.TrimSpace(rawMode))
			if m == "rf" || m == "deauth" || m == "sustained" {
				tier = model.StricterTier(tier, model.TierSustainedRF)
			} else if m == "destructive" {
				tier = model.StricterTier(tier, model.TierDestructive)
			}
		}
	}
	return tier
}

func classifyName(a string) model.ActionTier {
	switch a {
	case "read.list_scans",
		"read.get_scan",
		"read.list_hosts",
		"read.get_host",
		"read.list_findings",
		"read.get_finding",
		"read.list_wifi_aps",
		"read.list_web_targets",
		"read.get_approval",
		"read.list_audit",
		"redteam.list_techniques",
		"redteam.get_report",
		"remediate.list_plans",
		"remediate.propose_plan":
		return model.TierRead

	case "scan.start",
		"scan.wifi",
		"redteam.submit_plan",
		"redteam.verify_finding",
		"redteam.record_verdict",
		"redteam.run_web_tests",
		"remediate.verify_fix",
		"demo.gated_ping":
		return model.TierActiveNonDestructive

	case "redteam.run_step",
		"remediate.apply_plan":
		return model.TierDestructive

	case "redteam.start_rf_check":
		return model.TierSustainedRF
	}

	if strings.HasPrefix(a, "read.") {
		return model.TierRead
	}
	if strings.HasPrefix(a, "check:") {
		return model.TierActiveNonDestructive
	}
	if strings.Contains(a, "deauth") || strings.Contains(a, "_rf") || strings.Contains(a, ".rf") || strings.Contains(a, "sustained") {
		return model.TierSustainedRF
	}
	// Fail closed: any unknown or custom action is treated as destructive.
	return model.TierDestructive
}
