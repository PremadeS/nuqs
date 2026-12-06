// Runs an approved remediation plan's shell commands on the local host.

package remediate

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/nuqs-org/nuqs/internal/model"
)

// defaultApplyTimeout caps how long any single remediation command may run.
const defaultApplyTimeout = 60 * time.Second

// LiveApplier executes a human-approved remediation plan's commands on the
// local host. It only runs after Go has verified --allow-apply or
// --allow-destructive and single-use human approval (see ApplyPlan). Actions
// run in the order the plan lists them; the first failure stops the plan so
// the recorded rollback notes apply to a known point. Each command runs under
// a timeout with its output captured as evidence.
type LiveApplier struct {
	// Timeout caps one command. Zero means defaultApplyTimeout.
	Timeout time.Duration
	// Run executes one shell command and returns its combined output. Nil runs
	// it with "sh -c". Tests replace it so they don't touch the real host.
	Run func(ctx context.Context, command string) (string, error)
}

// NewLiveApplier returns a LiveApplier with a safe default per-command timeout.
func NewLiveApplier() *LiveApplier {
	return &LiveApplier{Timeout: defaultApplyTimeout}
}

func (a *LiveApplier) timeout() time.Duration {
	if a != nil && a.Timeout > 0 {
		return a.Timeout
	}
	return defaultApplyTimeout
}

func (a *LiveApplier) run(ctx context.Context, command string) (string, error) {
	if a != nil && a.Run != nil {
		return a.Run(ctx, command)
	}
	runCtx, cancel := context.WithTimeout(ctx, a.timeout())
	defer cancel()
	cmd := exec.CommandContext(runCtx, "sh", "-c", command)
	cmd.WaitDelay = 5 * time.Second
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return out.String(), err
}

// Apply runs each action's command in order and records what happened.
func (a *LiveApplier) Apply(ctx context.Context, plan model.RemediationPlan) (ApplyResult, error) {
	now := time.Now().UTC()
	var evidence []model.Evidence
	ran := 0
	for i, act := range plan.Actions {
		cmd := strings.TrimSpace(act.Command)
		if cmd == "" {
			evidence = append(evidence, model.Evidence{
				Kind:       "remediation_skip",
				Label:      fmt.Sprintf("action %d (%s)", i+1, act.Kind),
				Content:    "no command to run; description only: " + act.Description,
				CapturedAt: time.Now().UTC(),
			})
			continue
		}
		output, err := a.run(ctx, cmd)
		ran++
		label := fmt.Sprintf("action %d (%s)", i+1, act.Kind)
		if err != nil {
			evidence = append(evidence, model.Evidence{
				Kind:       "remediation_apply_failed",
				Label:      label,
				Content:    fmt.Sprintf("$ %s\n%s\nerror: %v", cmd, truncate(output, 2000), err),
				CapturedAt: time.Now().UTC(),
			})
			evidence = append(evidence, model.Evidence{
				Kind: "rollback", Label: "rollback_notes", Content: plan.RollbackNotes, CapturedAt: time.Now().UTC(),
			})
			return ApplyResult{
				Summary:  fmt.Sprintf("live remediation %q stopped at action %d/%d (%s): %v", plan.Title, i+1, len(plan.Actions), act.Kind, err),
				Evidence: evidence,
			}, fmt.Errorf("action %d (%s) failed: %w", i+1, act.Kind, err)
		}
		evidence = append(evidence, model.Evidence{
			Kind:       "remediation_apply",
			Label:      label,
			Content:    fmt.Sprintf("$ %s\n%s", cmd, truncate(output, 2000)),
			CapturedAt: time.Now().UTC(),
		})
	}
	evidence = append(evidence, model.Evidence{
		Kind: "rollback", Label: "rollback_notes", Content: plan.RollbackNotes, CapturedAt: now,
	})
	return ApplyResult{
		Summary:  fmt.Sprintf("live applier: ran %d command(s) for remediation %q on %s; rollback notes preserved", ran, plan.Title, plan.Target),
		Evidence: evidence,
	}, nil
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "\n... (truncated)"
}
