// Tests that ExecRunner captures tool output, including output produced before
// a continuous run is stopped at its deadline (the aireplay-ng case).

package deauth

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestExecRunnerRunOutputCaptures(t *testing.T) {
	out, err := ExecRunner{}.RunOutput(context.Background(), "echo", "hello-nuqs")
	if err != nil {
		t.Fatalf("RunOutput: %v", err)
	}
	if !strings.Contains(out, "hello-nuqs") {
		t.Fatalf("output %q should contain the echoed text", out)
	}
}

func TestExecRunnerRunOutputCapturesBeforeDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 800*time.Millisecond)
	defer cancel()
	// Prints a line, then blocks past the deadline. The line must still be
	// captured: this is exactly the aireplay-ng "--deauth 0" shape that used to
	// come back empty because the buffer was lost on SIGKILL.
	out, err := ExecRunner{}.RunOutput(ctx, "sh", "-c", "echo streamed-line; sleep 10")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected a deadline stop, got %v", err)
	}
	if !strings.Contains(out, "streamed-line") {
		t.Fatalf("output produced before the deadline must be captured; got %q", out)
	}
}
