// Tests for the live RF (deauth) executor, including monitor-mode lifecycle.

package redteam

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/nuqs-org/nuqs/internal/model"
)

// recRunner records every command (link setup, aireplay, teardown) in order.
type recRunner struct {
	calls []string
}

func (r *recRunner) Run(_ context.Context, name string, args ...string) error {
	r.calls = append(r.calls, strings.TrimSpace(name+" "+strings.Join(args, " ")))
	return nil
}

func (r *recRunner) joined() string { return strings.Join(r.calls, "\n") }

func (r *recRunner) aireplay() string {
	for _, c := range r.calls {
		if strings.Contains(c, "aireplay-ng") {
			return c
		}
	}
	return ""
}

func rfExecution() RFExecution {
	return RFExecution{
		ScanID:      7,
		AccessPoint: model.AccessPoint{BSSID: "02:11:22:33:44:55", SSID: "lab-open", PMF: model.PMFNone, Channel: 6},
		Duration:    2 * time.Second,
	}
}

func TestLiveRFExecutorTransmitsBroadcast(t *testing.T) {
	r := &recRunner{}
	e := NewLiveRFExecutor("wlan0mon", false, r) // monitor not managed
	res, err := e.Run(context.Background(), rfExecution())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	air := r.aireplay()
	if air == "" {
		t.Fatal("aireplay-ng was not run")
	}
	if !strings.Contains(air, "--deauth 0") || !strings.Contains(air, "-a 02:11:22:33:44:55") {
		t.Errorf("aireplay args wrong: %q", air)
	}
	if strings.Contains(air, "-c ") {
		t.Errorf("broadcast run should not set a client: %q", air)
	}
	// manage=false: no link setup commands.
	if strings.Contains(r.joined(), "airmon-ng") {
		t.Errorf("should not touch monitor mode when ManageMonitor is false:\n%s", r.joined())
	}
	if !strings.Contains(res.Summary, "broadcast") {
		t.Errorf("summary should note broadcast: %q", res.Summary)
	}
}

func TestLiveRFExecutorTargetsClient(t *testing.T) {
	r := &recRunner{}
	e := NewLiveRFExecutor("wlan0mon", false, r)
	ex := rfExecution()
	ex.Client = "AA:BB:CC:00:11:22"
	if _, err := e.Run(context.Background(), ex); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !strings.Contains(r.aireplay(), "-c AA:BB:CC:00:11:22") {
		t.Errorf("targeted run should pass -c <client>: %q", r.aireplay())
	}
}

func TestLiveRFExecutorManagesMonitorLifecycle(t *testing.T) {
	r := &recRunner{}
	e := NewLiveRFExecutor("wlan0", true, r) // manage monitor around transmit
	res, err := e.Run(context.Background(), rfExecution())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}

	// Order must be: enter monitor -> transmit -> restore managed.
	all := r.calls
	idx := func(sub string) int {
		for i, c := range all {
			if strings.Contains(c, sub) {
				return i
			}
		}
		return -1
	}
	enter := idx("airmon-ng start")
	tx := idx("aireplay-ng")
	restore := idx("airmon-ng stop")
	if enter < 0 || tx < 0 || restore < 0 {
		t.Fatalf("missing a lifecycle step (enter=%d tx=%d restore=%d):\n%s", enter, tx, restore, r.joined())
	}
	if !(enter < tx && tx < restore) {
		t.Errorf("wrong order: enter=%d transmit=%d restore=%d\n%s", enter, tx, restore, r.joined())
	}
	if idx("set channel 6") < 0 {
		t.Errorf("should set the AP's channel on the monitor interface:\n%s", r.joined())
	}
	// The deauth must transmit on the airmon-ng VIF (wlan0mon), not the raw
	// interface, since on iwlwifi the raw in-place monitor doesn't radiate.
	if a := r.aireplay(); !strings.Contains(a, "wlan0mon") {
		t.Errorf("deauth should transmit on the monitor VIF wlan0mon: %q", a)
	}
	// The managed-monitor path mirrors the manual flow: it must NOT stop
	// NetworkManager/wpa_supplicant (airmon-ng handles the radio).
	if strings.Contains(r.joined(), "systemctl") {
		t.Errorf("managed monitor must not touch system services:\n%s", r.joined())
	}
	if !strings.Contains(res.Summary, "monitor_managed=true") {
		t.Errorf("summary should record that monitor mode was managed: %q", res.Summary)
	}
}

func TestLiveRFExecutorRestoresAfterStop(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // operator stop handle fired before transmit
	r := &recRunner{}
	e := NewLiveRFExecutor("wlan0", true, r)
	res, err := e.Run(ctx, rfExecution())
	if err != nil {
		t.Fatalf("a cancelled run is an expected stop, not an error: %v", err)
	}
	if !res.StoppedEarly {
		t.Errorf("StoppedEarly should be true after cancel")
	}
	// Even on an early stop, monitor mode must be torn down.
	if !strings.Contains(r.joined(), "airmon-ng stop") {
		t.Errorf("monitor mode must be restored even when stopped early:\n%s", r.joined())
	}
}

func TestLiveRFExecutorRequiresInterface(t *testing.T) {
	e := NewLiveRFExecutor("", true, &recRunner{})
	if _, err := e.Run(context.Background(), rfExecution()); err == nil {
		t.Fatal("expected an error when no interface is configured")
	}
}
