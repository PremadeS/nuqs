// Switches a Wi-Fi interface into monitor mode and restores it afterward.

package deauth

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// linkCmdTimeout caps one iw/ip/nmcli/systemctl command. These are quick, and
// the timeout runs on a fresh context so teardown still works after the
// deauth's own duration context has already ended.
const linkCmdTimeout = 5 * time.Second

// interfererUnits are the systemd services that reclaim and retune the radio
// behind a monitor-mode interface. Even with the interface set unmanaged, these
// keep scanning across channels on the same physical radio, which sweeps it off
// the AP's channel so aireplay-ng never locks onto the beacon and no deauth is
// transmitted. Pausing them for the run (airmon-ng's "check kill") pins the
// radio to the target channel. Ordered most-dependent first so a single stop of
// NetworkManager takes its managed wpa_supplicant with it.
var interfererUnits = []string{"NetworkManager", "wpa_supplicant"}

// LinkManager puts a Wi-Fi interface into monitor mode on a channel and
// restores it to managed mode, so a bounded deauth can run end-to-end and the
// host's normal networking comes back on its own. It runs iw/ip/nmcli/systemctl
// through the same Runner used for the injection tool, so tests inject a fake
// and need no Wi-Fi hardware or root.
type LinkManager struct {
	// Runner runs iw/ip/nmcli/systemctl. Nil uses the real binaries.
	Runner Runner
	// StopServices pauses NetworkManager/wpa_supplicant for the duration of the
	// monitor session and restarts exactly those that were running when restore
	// is called. Without this the single radio is retuned mid-run and the deauth
	// has no effect, so it is on for the managed-monitor path. It briefly drops
	// the host's networking (restored on teardown); the MCP/approval traffic is
	// local, so an in-flight, already-approved run is unaffected.
	StopServices bool
}

func (m LinkManager) run(args ...string) error {
	r := m.Runner
	if r == nil {
		r = ExecRunner{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), linkCmdTimeout)
	defer cancel()
	return r.Run(ctx, args[0], args[1:]...)
}

// stopInterferers stops each active interferer service (airmon-ng's "check
// kill") and returns the ones it actually stopped, so restore restarts exactly
// those and leaves alone any that were already off. A unit that isn't active
// (or isn't installed) reports non-zero from `systemctl is-active` and is
// skipped. Stopping is best-effort: a failure to stop one is not fatal to the
// run, only less likely to be effective.
func (m LinkManager) stopInterferers() []string {
	var stopped []string
	for _, unit := range interfererUnits {
		if err := m.run("systemctl", "is-active", "--quiet", unit); err != nil {
			continue // not running (or not installed): nothing to stop or restart
		}
		if err := m.run("systemctl", "stop", unit); err == nil {
			stopped = append(stopped, unit)
		}
	}
	return stopped
}

// EnterMonitor brings up a monitor-mode interface on channel (skipped when
// channel is 0) and returns the name of the monitor interface to transmit on,
// plus a restore func that tears it down and hands the radio back to
// NetworkManager so Wi-Fi reconnects. restore is returned even when setup fails
// partway, so the caller can always defer it to undo whatever did take effect;
// it is best-effort and runs every step before reporting.
//
// It uses airmon-ng rather than switching the interface type in place with
// `iw set type monitor`. On some drivers (notably Intel iwlwifi) an in-place
// monitor interface accepts injected frames — aireplay-ng even prints "Sending
// DeAuth" — but the hardware never actually radiates them, so the deauth has no
// effect. airmon-ng creates a dedicated monitor VIF (e.g. wlan0 -> wlan0mon)
// that injects correctly, which is the setup that works by hand.
//
// When StopServices is set, NetworkManager/wpa_supplicant are paused first (so
// they can't retune the radio mid-run) and restart on restore.
func (m LinkManager) EnterMonitor(iface string, channel int) (monIface string, restore func() error, err error) {
	iface = strings.TrimSpace(iface)
	if iface == "" {
		return "", nil, ErrNoInterface
	}

	// Pause the services that would otherwise retune the radio, before touching
	// the interface, and capture which to restart so teardown is precise.
	var stopped []string
	if m.StopServices {
		stopped = m.stopInterferers()
	}

	// monIface is where the caller transmits. It defaults to the dedicated VIF
	// airmon-ng normally creates; if this airmon-ng converts the interface in
	// place instead, it is corrected to iface below. restore closes over it.
	monIface = iface + "mon"
	restore = func() error {
		var problems []string
		// airmon-ng stop removes the monitor VIF (or returns the interface to
		// managed mode when it converted in place).
		if err := m.run("airmon-ng", "stop", monIface); err != nil {
			problems = append(problems, err.Error())
		}
		// Best-effort: make sure the original interface is up and handed back to
		// NetworkManager to reconnect.
		_ = m.run("ip", "link", "set", iface, "up")
		_ = m.run("nmcli", "device", "set", iface, "managed", "yes")
		// Restart exactly the services we stopped, least-dependent last, so
		// starting NetworkManager brings its managed wpa_supplicant back itself.
		for i := len(stopped) - 1; i >= 0; i-- {
			_ = m.run("systemctl", "start", stopped[i])
		}
		_ = m.run("nmcli", "device", "connect", iface)
		if len(problems) > 0 {
			return fmt.Errorf("restore %s to managed mode: %s", iface, strings.Join(problems, "; "))
		}
		return nil
	}

	if err := m.run("airmon-ng", "start", iface); err != nil {
		return monIface, restore, fmt.Errorf("start monitor mode on %s with airmon-ng: %w", iface, err)
	}
	// Figure out the actual monitor interface: most airmon-ng versions make
	// <iface>mon, but some convert the interface itself. Probe for the VIF; if
	// it isn't there, the original interface is now the monitor one.
	if m.run("iw", "dev", monIface, "info") != nil {
		monIface = iface
	}
	if channel > 0 {
		if err := m.run("iw", "dev", monIface, "set", "channel", strconv.Itoa(channel)); err != nil {
			return monIface, restore, fmt.Errorf("set %s to channel %d: %w", monIface, channel, err)
		}
	}
	return monIface, restore, nil
}
