// Tests the monitor-mode lifecycle with a fake runner (no hardware or root).

package deauth

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// recordingRunner remembers every command, in order, and can fail a chosen one.
type recordingRunner struct {
	calls   []string
	failOn  string // substring; a command containing it returns failErr
	failErr error
}

func (r *recordingRunner) Run(_ context.Context, name string, args ...string) error {
	cmd := strings.TrimSpace(name + " " + strings.Join(args, " "))
	r.calls = append(r.calls, cmd)
	if r.failOn != "" && strings.Contains(cmd, r.failOn) {
		return r.failErr
	}
	return nil
}

func (r *recordingRunner) joined() string { return strings.Join(r.calls, "\n") }

func TestEnterMonitorSetupAndRestore(t *testing.T) {
	r := &recordingRunner{}
	lm := LinkManager{Runner: r}

	mon, restore, err := lm.EnterMonitor("wlan0", 6)
	if err != nil {
		t.Fatalf("EnterMonitor: %v", err)
	}
	// With the fake runner every command "succeeds", so the VIF probe passes
	// and the monitor interface is the airmon-ng VIF.
	if mon != "wlan0mon" {
		t.Errorf("monitor interface = %q, want wlan0mon", mon)
	}
	setup := r.joined()
	for _, want := range []string{
		"airmon-ng start wlan0",
		"iw dev wlan0mon set channel 6",
	} {
		if !strings.Contains(setup, want) {
			t.Errorf("setup missing %q; got:\n%s", want, setup)
		}
	}

	r.calls = nil
	if err := restore(); err != nil {
		t.Fatalf("restore: %v", err)
	}
	down := r.joined()
	for _, want := range []string{
		"airmon-ng stop wlan0mon",
		"nmcli device set wlan0 managed yes",
	} {
		if !strings.Contains(down, want) {
			t.Errorf("restore missing %q; got:\n%s", want, down)
		}
	}
}

func TestEnterMonitorConvertsInPlaceWhenNoVIF(t *testing.T) {
	// This airmon-ng converts the interface itself: the <iface>mon probe fails,
	// so the monitor interface is the original one.
	r := &recordingRunner{failOn: "iw dev wlan0mon info", failErr: errors.New("No such device")}
	mon, _, err := (LinkManager{Runner: r}).EnterMonitor("wlan0", 6)
	if err != nil {
		t.Fatalf("EnterMonitor: %v", err)
	}
	if mon != "wlan0" {
		t.Errorf("monitor interface = %q, want wlan0 (in-place conversion)", mon)
	}
	if !strings.Contains(r.joined(), "iw dev wlan0 set channel 6") {
		t.Errorf("channel should be set on the converted interface; got:\n%s", r.joined())
	}
}

func TestEnterMonitorSkipsChannelWhenZero(t *testing.T) {
	r := &recordingRunner{}
	if _, _, err := (LinkManager{Runner: r}).EnterMonitor("wlan0", 0); err != nil {
		t.Fatalf("EnterMonitor: %v", err)
	}
	if strings.Contains(r.joined(), "set channel") {
		t.Errorf("should not set a channel when channel is 0; got:\n%s", r.joined())
	}
}

func TestEnterMonitorReturnsRestoreOnFailure(t *testing.T) {
	r := &recordingRunner{failOn: "airmon-ng start", failErr: errors.New("airmon-ng not found")}
	_, restore, err := (LinkManager{Runner: r}).EnterMonitor("wlan0", 6)
	if err == nil {
		t.Fatal("expected an error when starting monitor mode fails")
	}
	if restore == nil {
		t.Fatal("restore must be returned even when setup fails, so the caller can undo partial changes")
	}
	// Restore still attempts to tear the monitor interface down.
	r.failOn = ""
	if err := restore(); err != nil {
		t.Fatalf("restore after partial setup: %v", err)
	}
	if !strings.Contains(r.joined(), "airmon-ng stop") {
		t.Errorf("restore should stop the monitor interface; got:\n%s", r.joined())
	}
}

func TestEnterMonitorRequiresInterface(t *testing.T) {
	if _, _, err := (LinkManager{}).EnterMonitor("", 6); err == nil {
		t.Fatal("expected an error for an empty interface")
	}
}

func TestEnterMonitorStopsAndRestartsInterferers(t *testing.T) {
	r := &recordingRunner{} // all commands succeed: both services report active
	lm := LinkManager{Runner: r, StopServices: true}

	_, restore, err := lm.EnterMonitor("wlan0", 161)
	if err != nil {
		t.Fatalf("EnterMonitor: %v", err)
	}
	setup := r.calls

	idx := func(calls []string, sub string) int {
		for i, c := range calls {
			if strings.Contains(c, sub) {
				return i
			}
		}
		return -1
	}

	// Both interferers must be stopped, and before the monitor VIF is brought
	// up, or they retune the radio during setup.
	stopNM := idx(setup, "systemctl stop NetworkManager")
	stopWPA := idx(setup, "systemctl stop wpa_supplicant")
	monitor := idx(setup, "airmon-ng start")
	if stopNM < 0 || stopWPA < 0 {
		t.Fatalf("both interferers must be stopped; got:\n%s", r.joined())
	}
	if !(stopNM < monitor && stopWPA < monitor) {
		t.Errorf("services must be stopped before entering monitor mode; got:\n%s", r.joined())
	}

	r.calls = nil
	if err := restore(); err != nil {
		t.Fatalf("restore: %v", err)
	}
	down := r.calls
	startNM := idx(down, "systemctl start NetworkManager")
	startWPA := idx(down, "systemctl start wpa_supplicant")
	teardown := idx(down, "airmon-ng stop")
	if startNM < 0 || startWPA < 0 {
		t.Fatalf("both stopped interferers must be restarted on teardown; got:\n%s", r.joined())
	}
	// Restart after the monitor VIF is torn down, least-dependent last.
	if !(teardown < startWPA && startWPA < startNM) {
		t.Errorf("restart order should be (stop monitor) -> wpa_supplicant -> NetworkManager; got:\n%s", r.joined())
	}
}

func TestEnterMonitorLeavesInactiveInterferersAlone(t *testing.T) {
	// wpa_supplicant reports inactive: it must be neither stopped nor restarted.
	r := &recordingRunner{failOn: "is-active --quiet wpa_supplicant", failErr: errors.New("inactive")}
	lm := LinkManager{Runner: r, StopServices: true}

	_, restore, err := lm.EnterMonitor("wlan0", 161)
	if err != nil {
		t.Fatalf("EnterMonitor: %v", err)
	}
	if err := restore(); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if strings.Contains(r.joined(), "systemctl stop wpa_supplicant") {
		t.Errorf("an inactive service must not be stopped; got:\n%s", r.joined())
	}
	if strings.Contains(r.joined(), "systemctl start wpa_supplicant") {
		t.Errorf("a service we never stopped must not be started; got:\n%s", r.joined())
	}
	if !strings.Contains(r.joined(), "systemctl stop NetworkManager") {
		t.Errorf("an active service should still be stopped; got:\n%s", r.joined())
	}
}

func TestEnterMonitorLeavesServicesAloneWhenDisabled(t *testing.T) {
	r := &recordingRunner{} // StopServices defaults false
	if _, _, err := (LinkManager{Runner: r}).EnterMonitor("wlan0", 161); err != nil {
		t.Fatalf("EnterMonitor: %v", err)
	}
	if strings.Contains(r.joined(), "systemctl") {
		t.Errorf("must not touch services unless StopServices is set; got:\n%s", r.joined())
	}
}
