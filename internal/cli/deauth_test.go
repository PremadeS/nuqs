// Tests "nuqs deauth" with a fake injection runner, so no Wi-Fi hardware or
// root is needed.

package cli

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// fakeDeauthRunner records the call and returns a fixed error.
type fakeDeauthRunner struct {
	called bool
	args   []string
	err    error
}

func (f *fakeDeauthRunner) Run(ctx context.Context, name string, args ...string) error {
	f.called = true
	f.args = args
	return f.err
}

func TestDeauthRuns(t *testing.T) {
	app, out, errOut := newApp(t, &fakeRunner{})
	r := &fakeDeauthRunner{}
	app.DeauthRunner = r
	code := app.Run(context.Background(), []string{
		"deauth", "--iface", "wlan0mon", "--bssid", "02:11:22:33:44:55",
		"--duration", "1s", "--allow-destructive",
	})
	if code != ExitOK {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if !r.called {
		t.Fatal("the runner was never called")
	}
	if !strings.Contains(out.String(), "Done. Sent deauth frames at 02:11:22:33:44:55") {
		t.Errorf("output: %s", out)
	}
}

func TestDeauthNeedsConfirmation(t *testing.T) {
	app, _, errOut := newApp(t, &fakeRunner{})
	r := &fakeDeauthRunner{}
	app.DeauthRunner = r
	code := app.Run(context.Background(), []string{
		"deauth", "--iface", "wlan0mon", "--bssid", "02:11:22:33:44:55",
	})
	if code != ExitUsage {
		t.Fatalf("exit %d, want ExitUsage", code)
	}
	if r.called {
		t.Error("the runner ran without --allow-destructive")
	}
	if !strings.Contains(errOut.String(), "--allow-destructive") {
		t.Errorf("stderr should explain the flag: %s", errOut)
	}
}

func TestDeauthNeedsTarget(t *testing.T) {
	app, _, _ := newApp(t, &fakeRunner{})
	app.DeauthRunner = &fakeDeauthRunner{}
	code := app.Run(context.Background(), []string{"deauth", "--allow-destructive"})
	if code != ExitUsage {
		t.Fatalf("exit %d, want ExitUsage", code)
	}
}

func TestDeauthToolError(t *testing.T) {
	app, _, errOut := newApp(t, &fakeRunner{})
	app.DeauthRunner = &fakeDeauthRunner{err: errors.New("monitor mode is not enabled")}
	code := app.Run(context.Background(), []string{
		"deauth", "--iface", "wlan0mon", "--bssid", "02:11:22:33:44:55", "--allow-destructive",
	})
	if code != ExitError {
		t.Fatalf("exit %d, want ExitError: %s", code, errOut)
	}
}
