// Package deauth sends 802.11 deauthentication frames at a Wi-Fi access point
// to prove that a network without Protected Management Frames can have its
// clients knocked off. Unlike internal/wifi, which only listens, this package
// transmits, so it needs an interface already in monitor mode, root, and the
// caller's explicit go-ahead. Only ever run it against a network you own.
//
// It shells out to aireplay-ng (from aircrack-ng) rather than injecting frames
// itself: the tool is standard, and keeping the radio work outside Nuqs keeps
// this package small and testable. The caller interprets the outcome, and the
// MCP tool and CLI both drive the same Deauther, so the safety checks live in
// one place.
package deauth

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"
)

// DefaultDuration is how long a deauth sends frames when the caller doesn't say.
const DefaultDuration = 10 * time.Second

// DefaultMaxDuration caps how long one run may transmit. A run that asks for
// longer is refused. It's a hard limit in Go, not a suggestion to the caller,
// so no argument can turn a short proof into a sustained jam.
const DefaultMaxDuration = 60 * time.Second

// ErrNoInterface is returned when no monitor-mode interface was given.
var ErrNoInterface = errors.New("a monitor-mode Wi-Fi interface is required (like wlan0mon)")

// Runner runs the injection tool. Tests swap it out so they don't need Wi-Fi
// hardware or root.
type Runner interface {
	// Run executes name with args and blocks until it exits or ctx is done.
	// When ctx's deadline stops it, Run returns ctx.Err(), which the Deauther
	// reads as "ran for the whole duration", not a failure.
	Run(ctx context.Context, name string, args ...string) error
}

// OutputRunner is an optional Runner that also returns the tool's combined
// stdout+stderr. The Deauther uses it when available so the caller can see what
// aireplay-ng actually did — the channel it locked, whether it heard the AP's
// beacon, and how many frames it sent — instead of only whether it errored.
// "Ran without error" is not the same as "frames landed", and this output is
// how the difference becomes visible.
type OutputRunner interface {
	RunOutput(ctx context.Context, name string, args ...string) (string, error)
}

// ExecRunner runs the real aireplay-ng.
type ExecRunner struct{}

// RunOutput executes the command and returns its combined output. A ctx
// deadline stopping a continuous --deauth 0 run is the expected end, so the
// captured output so far is returned alongside ctx.Err().
func (ExecRunner) RunOutput(ctx context.Context, name string, args ...string) (string, error) {
	// A continuous run (aireplay-ng --deauth 0) only ends when we stop it at the
	// deadline. Two things must line up for its output to survive that:
	//   1. Line-buffer it. Through a pipe libc fully buffers stdout, so the
	//      animated status lines sit in a buffer that is lost on SIGKILL. stdbuf
	//      forces line buffering so each line reaches us as it is printed.
	//   2. Stop it gracefully. Cancel sends SIGINT (not SIGKILL) so the tool can
	//      flush and exit; WaitDelay hard-kills only if it ignores that.
	runName, runArgs := name, args
	if stdbuf, err := exec.LookPath("stdbuf"); err == nil {
		runName = stdbuf
		runArgs = append([]string{"-oL", "-eL", name}, args...)
	}
	var buf bytes.Buffer
	cmd := exec.CommandContext(ctx, runName, runArgs...)
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
	cmd.WaitDelay = 3 * time.Second
	err := cmd.Run()
	out := strings.TrimSpace(buf.String())
	if err != nil {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		if out != "" {
			return out, fmt.Errorf("%s failed: %w: %s", name, err, lastChars(out, 300))
		}
		return out, fmt.Errorf("%s failed: %w", name, err)
	}
	return out, nil
}

func lastChars(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}

// Run executes the command. If it fails for a reason other than ctx ending,
// the error includes the end of its stderr so the user can see why (most
// often the interface isn't in monitor mode).
func (ExecRunner) Run(ctx context.Context, name string, args ...string) error {
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stderr = &stderr
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 300 {
			msg = msg[len(msg)-300:]
		}
		if msg != "" {
			return fmt.Errorf("%s failed: %w: %s", name, err, msg)
		}
		return fmt.Errorf("%s failed: %w", name, err)
	}
	return nil
}

// Request is one deauth to send.
type Request struct {
	// Interface is a Wi-Fi interface already in monitor mode, on the AP's channel.
	Interface string
	// BSSID is the MAC of the access point to deauth.
	BSSID string
	// Client is the MAC of one client to kick off. Empty deauths every client
	// on the AP (a broadcast). Prefer a single client you own: a broadcast hits
	// every device on the AP, which may include ones that aren't yours.
	Client string
	// Duration is how long to send frames. It must be positive and no more
	// than the Deauther's MaxDuration.
	Duration time.Duration
}

// Summary records what a deauth did, for the report and the MCP evidence.
type Summary struct {
	Tool      string        // the injection tool used
	Interface string        // the monitor-mode interface
	BSSID     string        // the access point
	Client    string        // the client, empty for a broadcast
	Requested time.Duration // the duration asked for
	Ran       time.Duration // how long it actually sent for
	Args      []string      // the exact arguments passed to the tool
	Output    string        // the tool's combined output, when the runner captures it
}

// Deauther sends deauth frames through a Runner.
type Deauther struct {
	// Runner runs the tool. Nil uses the real aireplay-ng.
	Runner Runner
	// Tool is the injection binary. Empty means "aireplay-ng".
	Tool string
	// MaxDuration caps one run. Zero means DefaultMaxDuration.
	MaxDuration time.Duration
}

// Run sends deauth frames for req.Duration and returns what it did. It
// validates everything itself: a missing interface, a malformed MAC, a
// non-positive duration or one over the cap are all refused before anything
// is transmitted.
func (d Deauther) Run(ctx context.Context, req Request) (Summary, error) {
	tool := d.Tool
	if tool == "" {
		tool = "aireplay-ng"
	}
	max := d.MaxDuration
	if max == 0 {
		max = DefaultMaxDuration
	}
	if req.Interface == "" {
		return Summary{}, ErrNoInterface
	}
	if _, err := net.ParseMAC(req.BSSID); err != nil {
		return Summary{}, fmt.Errorf("bad BSSID %q, expected a MAC like 02:11:22:33:44:55", req.BSSID)
	}
	if req.Client != "" {
		if _, err := net.ParseMAC(req.Client); err != nil {
			return Summary{}, fmt.Errorf("bad client %q, expected a MAC like 02:11:22:33:44:55", req.Client)
		}
	}
	if req.Duration <= 0 {
		return Summary{}, errors.New("duration must be positive")
	}
	if req.Duration > max {
		return Summary{}, fmt.Errorf("duration %s is over the %s limit", req.Duration, max)
	}

	// --deauth 0 sends frames continuously. We run it under a deadline and let
	// the deadline stop it, which gives a clean "send for this long" with no
	// frame counting to get wrong. This is deliberately the exact invocation
	// that works by hand on an airmon-ng monitor VIF:
	//   aireplay-ng --deauth 0 -a <bssid> [-c <client>] <iface>mon
	args := []string{"--deauth", "0", "-a", req.BSSID}
	if req.Client != "" {
		args = append(args, "-c", req.Client)
	}
	args = append(args, req.Interface)

	runner := d.Runner
	if runner == nil {
		runner = ExecRunner{}
	}
	runCtx, cancel := context.WithTimeout(ctx, req.Duration)
	defer cancel()

	start := time.Now()
	var output string
	var err error
	if or, ok := runner.(OutputRunner); ok {
		output, err = or.RunOutput(runCtx, tool, args...)
	} else {
		err = runner.Run(runCtx, tool, args...)
	}
	sum := Summary{
		Tool:      tool,
		Interface: req.Interface,
		BSSID:     req.BSSID,
		Client:    req.Client,
		Requested: req.Duration,
		Ran:       time.Since(start),
		Args:      args,
		Output:    output,
	}
	if err != nil {
		// The deadline stopping the tool is the expected, successful end.
		if errors.Is(err, context.DeadlineExceeded) {
			return sum, nil
		}
		// The caller cancelled (Ctrl-C): report that, not a tool failure.
		if ctx.Err() != nil {
			return sum, ctx.Err()
		}
		return sum, err
	}
	// The tool exited on its own before the deadline. For --deauth 0 that's
	// unusual, but it ran without error, so report success.
	return sum, nil
}
