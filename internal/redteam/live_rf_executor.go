// Transmits real 802.11 deauth frames for an approved, in-scope RF check.

package redteam

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/nuqs-org/nuqs/internal/deauth"
	"github.com/nuqs-org/nuqs/internal/model"
)

// LiveRFExecutor transmits real 802.11 deauthentication frames at an approved
// BSSID. It only ever runs after Go has verified Linux, that the BSSID is in a
// saved Wi-Fi scan, that the AP does not require PMF, --allow-destructive, a
// bounded duration, and single-use human approval (see approve.CheckRFScope
// and StartRFCheck). The monitor-mode interface is chosen by the operator when
// they start the server (nuqs mcp --rf-iface), never by the agent, so the
// agent can request a deauth but can't pick the radio that transmits.
//
// When ManageMonitor is set, one approved RF check is self-contained: it
// switches the interface into monitor mode on the AP's channel, transmits, and
// always restores managed mode afterward so the host's Wi-Fi comes back on its
// own — even if the transmit fails or the operator stops it early.
type LiveRFExecutor struct {
	// Iface is the Wi-Fi interface to transmit through. With ManageMonitor it
	// is switched into monitor mode and back; without, it must already be in
	// monitor mode on the AP's channel.
	Iface string
	// ManageMonitor makes the executor enter and restore monitor mode around
	// the transmit instead of assuming the interface is already set up.
	ManageMonitor bool
	// Runner runs the injection tool and the iw/ip/nmcli link commands. Nil
	// uses the real binaries.
	Runner deauth.Runner
}

// NewLiveRFExecutor returns a LiveRFExecutor bound to an interface. When
// manageMonitor is true it sets up and tears down monitor mode itself.
func NewLiveRFExecutor(iface string, manageMonitor bool, runner deauth.Runner) *LiveRFExecutor {
	return &LiveRFExecutor{Iface: strings.TrimSpace(iface), ManageMonitor: manageMonitor, Runner: runner}
}

// Run optionally sets up monitor mode, sends deauth frames at the scoped BSSID
// for req.Duration (broadcast, or targeted when req.Client is set), and always
// restores managed mode when it managed it. It stops early when ctx is
// cancelled (the operator's stop handle) and treats the bounded deadline as a
// clean, successful end.
func (e *LiveRFExecutor) Run(ctx context.Context, req RFExecution) (RFResult, error) {
	if e == nil || strings.TrimSpace(e.Iface) == "" {
		return RFResult{}, errors.New("no monitor-mode interface configured for live RF; start with: nuqs mcp --allow-destructive --rf-iface wlan0")
	}
	ap := req.AccessPoint
	start := time.Now()

	// txIface is the interface the deauth transmits through. Without managed
	// monitor mode it is the operator-provided interface (already in monitor
	// mode); with it, EnterMonitor brings up a monitor VIF and names the
	// interface to use, which on iwlwifi is the airmon-ng VIF (e.g. wlan0mon),
	// not the original interface.
	txIface := e.Iface
	monitorManaged := false
	if e.ManageMonitor {
		// Mirror the known-good manual flow exactly: airmon-ng brings up the
		// monitor VIF, we set the AP's channel, aireplay-ng transmits, and
		// airmon-ng tears it down. NetworkManager/wpa_supplicant are left
		// running (StopServices stays off) — airmon-ng's VIF handles channel
		// pinning, and stopping them is unnecessary and was the one thing the
		// working by-hand sequence did not do.
		lm := deauth.LinkManager{Runner: e.Runner}
		mon, restore, err := lm.EnterMonitor(e.Iface, ap.Channel)
		if restore != nil {
			// Restore on a background context: by the time a full-duration run
			// ends, ctx is already done, and the link commands must still run.
			defer func() { _ = restore() }()
		}
		if err != nil {
			return RFResult{Elapsed: time.Since(start)}, fmt.Errorf("prepare monitor mode on %s: %w", e.Iface, err)
		}
		txIface = mon
		monitorManaged = true
	}

	d := deauth.Deauther{Runner: e.Runner, MaxDuration: req.Duration}
	sum, err := d.Run(ctx, deauth.Request{
		Interface: txIface,
		BSSID:     ap.BSSID,
		Client:    req.Client,
		Duration:  req.Duration,
	})
	elapsed := time.Since(start)
	stopped := errors.Is(ctx.Err(), context.Canceled)

	// A caller cancel (the stop handle) is an expected end, not a failure.
	if err != nil && !stopped {
		return RFResult{StoppedEarly: stopped, Elapsed: elapsed}, err
	}

	who := "every client (broadcast)"
	if req.Client != "" {
		who = "client " + req.Client
	}
	effect := injectionEffect(sum.Output)
	summary := fmt.Sprintf("live RF: deauth at BSSID %s (%s, PMF=%s) targeting %s via %s for %s using %s; monitor_managed=%v, stopped_early=%v; %s",
		ap.BSSID, ap.SSID, ap.PMF, who, txIface, sum.Ran.Round(time.Second), sum.Tool, monitorManaged, stopped, effect)

	evidence := []model.Evidence{
		{Kind: "rf_deauth", Label: ap.BSSID, Content: summary, CapturedAt: time.Now().UTC()},
	}
	if out := strings.TrimSpace(sum.Output); out != "" {
		evidence = append(evidence, model.Evidence{
			Kind: "rf_deauth_output", Label: sum.Tool, Content: truncateOutput(out, 4000), CapturedAt: time.Now().UTC(),
		})
	}
	return RFResult{
		StoppedEarly: stopped,
		Elapsed:      elapsed,
		Summary:      summary,
		Evidence:     evidence,
	}, nil
}

// injectionEffect reads aireplay-ng's output to say whether frames actually
// went out, so a run that merely sat waiting for a beacon isn't reported as a
// confirmed deauth. Empty output (e.g. a fake runner in tests) is reported as
// unknown rather than a false positive or negative.
func injectionEffect(output string) string {
	out := strings.ToLower(output)
	// aireplay-ng prints a one-line "Waiting for beacon frame" preamble and
	// then, once it hears the AP's beacon, starts "Sending ... DeAuth". So a
	// "Sending" line is proof it locked and transmitted — the preamble is not a
	// failure. It only never locked if it kept waiting and never sent anything.
	sent := strings.Contains(out, "sending") && strings.Contains(out, "deauth")
	switch {
	case out == "":
		return "effect=unknown (no tool output captured)"
	case sent:
		// Broadcast deauth frames (receiver FF:FF:FF:FF:FF:FF) are not
		// acknowledged, so the radio alone can't prove a specific client
		// dropped. "sent" is the honest ceiling for broadcast; observe the
		// client (or use a targeted -c run, which reports ACKs) to validate.
		return "effect=sent: aireplay-ng locked onto the AP and transmitted deauth frames (broadcast is unacknowledged, so confirm a client dropped to validate the finding)"
	case strings.Contains(out, "waiting for beacon frame"):
		return "effect=NONE: aireplay-ng kept waiting for the AP's beacon and transmitted nothing (wrong channel, or the AP is not present) "
	default:
		return "effect=unclear: check the captured tool output"
	}
}

func truncateOutput(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "\n... (truncated)"
}
