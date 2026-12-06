// Tests for the live remediation applier.

package remediate

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/nuqs-org/nuqs/internal/model"
)

func TestLiveApplierRunsActionsInOrder(t *testing.T) {
	var ran []string
	a := &LiveApplier{Run: func(_ context.Context, command string) (string, error) {
		ran = append(ran, command)
		return "ok", nil
	}}
	plan := model.RemediationPlan{
		Title:         "close redis",
		Target:        "127.0.0.1:16379",
		RollbackNotes: "restart with old config",
		Actions: []model.RemediationAction{
			{Kind: "config", Command: "echo first", Reversible: true},
			{Kind: "firewall", Command: "echo second", Reversible: true},
		},
	}
	res, err := a.Apply(context.Background(), plan)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if len(ran) != 2 || ran[0] != "echo first" || ran[1] != "echo second" {
		t.Errorf("commands ran = %v, want [echo first, echo second]", ran)
	}
	if !strings.Contains(res.Summary, "ran 2 command(s)") {
		t.Errorf("summary %q should report 2 commands", res.Summary)
	}
}

func TestLiveApplierStopsOnFirstFailure(t *testing.T) {
	var ran []string
	a := &LiveApplier{Run: func(_ context.Context, command string) (string, error) {
		ran = append(ran, command)
		if strings.Contains(command, "boom") {
			return "nope", errors.New("exit 1")
		}
		return "ok", nil
	}}
	plan := model.RemediationPlan{
		Title: "risky",
		Actions: []model.RemediationAction{
			{Kind: "config", Command: "echo ok"},
			{Kind: "patch", Command: "boom"},
			{Kind: "config", Command: "echo never"},
		},
	}
	_, err := a.Apply(context.Background(), plan)
	if err == nil {
		t.Fatal("expected an error when an action fails")
	}
	if len(ran) != 2 {
		t.Errorf("ran %d commands, want 2 (should stop after the failure)", len(ran))
	}
}

func TestLiveApplierSkipsEmptyCommand(t *testing.T) {
	called := false
	a := &LiveApplier{Run: func(_ context.Context, _ string) (string, error) {
		called = true
		return "", nil
	}}
	plan := model.RemediationPlan{
		Title:   "notes only",
		Actions: []model.RemediationAction{{Kind: "manual", Description: "do it by hand"}},
	}
	res, err := a.Apply(context.Background(), plan)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if called {
		t.Error("an action with no command should not run anything")
	}
	if !strings.Contains(res.Summary, "ran 0 command(s)") {
		t.Errorf("summary %q should report 0 commands", res.Summary)
	}
}
