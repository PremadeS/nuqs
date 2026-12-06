// Tests for verification report HTML, JSON, and text exporters.

package output

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/nuqs-org/nuqs/internal/model"
)

func TestVerificationExports(t *testing.T) {
	rep := VerificationReport{
		ScanID:      42,
		ScanName:    "Lab verification",
		Targets:     []string{"10.0.0.5"},
		GeneratedAt: time.Now().UTC(),
		Findings: []model.Finding{
			{
				ID:             "redis-no-auth|10.0.0.5|6379/tcp",
				CheckID:        "redis-no-auth",
				Title:          "Redis without auth",
				Severity:       model.High,
				Confidence:     model.Confirmed,
				Host:           "10.0.0.5",
				Port:           6379,
				Protocol:       "tcp",
				Exploitability: model.VerdictConfirmed,
			},
		},
		Verdicts: []model.Verdict{
			{
				FindingID:        "redis-no-auth|10.0.0.5|6379/tcp",
				Verdict:          model.VerdictConfirmed,
				Reason:           "Answered PING",
				Confidence:       model.Confirmed,
				OriginalSeverity: model.High,
				AdjustedSeverity: model.Critical,
				EvidenceSummary:  "+PONG",
			},
		},
		Attempts: []model.Attempt{
			{
				ID:         "att-1",
				Kind:       "verify",
				Technique:  "check:redis-no-auth",
				Target:     "10.0.0.5:6379",
				Status:     "completed",
				ApprovalID: "apr-1",
				Summary:    "Confirmed open Redis",
				CreatedAt:  time.Now().UTC(),
				Steps: []model.Step{
					{Seq: 1, Action: "check:redis-no-auth", Tier: model.TierActiveNonDestructive, Outcome: "confirmed", Payload: "PING", Response: "+PONG"},
				},
			},
		},
		Remediations: []model.RemediationPlan{
			{
				ID:            "rem-1",
				Title:         "Enable Redis AUTH",
				Target:        "10.0.0.5:6379",
				Status:        "verified",
				Verified:      true,
				VerifyDetail:  "check passed",
				RollbackNotes: "Restore redis.conf backup",
				Actions:       []model.RemediationAction{{Kind: "config", Description: "Set requirepass"}},
			},
		},
	}

	if counts := rep.VerdictCounts(); counts[model.VerdictConfirmed] != 1 {
		t.Fatalf("VerdictCounts = %+v", counts)
	}

	var htmlBuf bytes.Buffer
	if err := VerificationHTML(&htmlBuf, rep); err != nil {
		t.Fatalf("VerificationHTML: %v", err)
	}
	if !strings.Contains(htmlBuf.String(), "Nuqs verification") || !strings.Contains(htmlBuf.String(), "verified fixed") {
		t.Fatalf("unexpected HTML output: %s", htmlBuf.String())
	}

	var jsonBuf bytes.Buffer
	if err := VerificationJSON(&jsonBuf, rep); err != nil {
		t.Fatalf("VerificationJSON: %v", err)
	}
	var decoded VerificationReport
	if err := json.Unmarshal(jsonBuf.Bytes(), &decoded); err != nil || decoded.ScanID != 42 {
		t.Fatalf("VerificationJSON round-trip failed: %v", err)
	}

	var txtBuf bytes.Buffer
	if err := VerificationText(&txtBuf, rep); err != nil {
		t.Fatalf("VerificationText: %v", err)
	}
	if !strings.Contains(txtBuf.String(), "[CONFIRMED]") || !strings.Contains(txtBuf.String(), "Enable Redis AUTH") {
		t.Fatalf("unexpected text output: %s", txtBuf.String())
	}
}
