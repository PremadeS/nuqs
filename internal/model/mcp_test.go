// Tests for MCP safety tiers, verdicts, and approval status helpers.

package model

import "testing"

func TestActionTierHelpers(t *testing.T) {
	cases := []struct {
		raw  string
		want ActionTier
		rank int
	}{
		{"read", TierRead, 0},
		{"ACTIVE_NON_DESTRUCTIVE", TierActiveNonDestructive, 1},
		{" destructive ", TierDestructive, 2},
		{"sustained_rf", TierSustainedRF, 3},
	}
	for _, tc := range cases {
		got, err := ParseActionTier(tc.raw)
		if err != nil {
			t.Fatalf("ParseActionTier(%q): %v", tc.raw, err)
		}
		if got != tc.want || !got.Valid() || got.Rank() != tc.rank {
			t.Errorf("ParseActionTier(%q) = %q (rank %d), want %q (rank %d)", tc.raw, got, got.Rank(), tc.want, tc.rank)
		}
	}
	if _, err := ParseActionTier("bogus"); err == nil {
		t.Error("expected error for unknown action tier")
	}
	if ActionTier("bogus").Valid() {
		t.Error("bogus tier should not be valid")
	}
	if ActionTier("bogus").Rank() <= TierSustainedRF.Rank() {
		t.Error("unknown tier must fail closed with highest rank")
	}

	if got := StricterTier(TierRead, TierDestructive); got != TierDestructive {
		t.Errorf("StricterTier(read, destructive) = %q, want destructive", got)
	}
	if got := StricterTier(TierSustainedRF, TierRead); got != TierSustainedRF {
		t.Errorf("StricterTier(sustained_rf, read) = %q, want sustained_rf", got)
	}
	if got := StricterTier(TierRead, ActionTier("unknown")); got != TierSustainedRF {
		t.Errorf("StricterTier with invalid tier = %q, want sustained_rf", got)
	}
}

func TestVerdictAndApprovalStatus(t *testing.T) {
	verdicts := []struct {
		raw   string
		want  VerdictKind
		label string
	}{
		{"confirmed", VerdictConfirmed, "confirmed"},
		{"blocked", VerdictBlocked, "blocked"},
		{"exposed", VerdictExposed, "exposed"},
		{"false_positive", VerdictFalsePositive, "false positive"},
		{"inconclusive", VerdictInconclusive, "inconclusive"},
	}
	for _, tc := range verdicts {
		got, err := ParseVerdictKind(tc.raw)
		if err != nil {
			t.Fatalf("ParseVerdictKind(%q): %v", tc.raw, err)
		}
		if got != tc.want || !got.Valid() || got.Label() != tc.label {
			t.Errorf("ParseVerdictKind(%q) = %q (%q), want %q (%q)", tc.raw, got, got.Label(), tc.want, tc.label)
		}
	}
	if _, err := ParseVerdictKind("nope"); err == nil {
		t.Error("expected error for unknown verdict")
	}
	if VerdictKind("custom").Label() != "custom" {
		t.Error("unexpected fallback label")
	}

	for _, st := range []ApprovalStatus{ApprovalPending, ApprovalApproved, ApprovalDenied, ApprovalExpired, ApprovalExecuted} {
		if !st.Valid() {
			t.Errorf("status %q should be valid", st)
		}
	}
	if ApprovalStatus("bad").Valid() {
		t.Error("bad approval status should be invalid")
	}
}
