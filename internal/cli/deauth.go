// "nuqs deauth": sends 802.11 deauth frames to prove a Wi-Fi network without
// PMF can have its clients knocked off. It transmits, so it only runs with
// --allow-destructive, and only against a network you own.

package cli

import (
	"context"
	"flag"
	"fmt"
	"time"

	"github.com/nuqs-org/nuqs/internal/deauth"
)

func (a *App) deauth(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("deauth", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	iface := fs.String("iface", "", "Wi-Fi interface already in monitor mode, on the AP's channel (like wlan0mon)")
	bssid := fs.String("bssid", "", "MAC of the access point to deauth (the BSSID)")
	client := fs.String("client", "", "MAC of one client to deauth (default: every client on the AP)")
	duration := fs.Duration("duration", deauth.DefaultDuration, "how long to send frames")
	allow := fs.Bool("allow-destructive", false, "required: confirm you own this network and want to transmit")
	if err := fs.Parse(args); err != nil {
		return ExitUsage
	}
	if *iface == "" || *bssid == "" {
		fmt.Fprintln(a.Stderr, "deauth needs --iface and --bssid. See nuqs deauth -h.")
		return ExitUsage
	}
	if !*allow {
		fmt.Fprintln(a.Stderr, "deauth transmits deauthentication frames and will knock devices off the network.")
		fmt.Fprintln(a.Stderr, "Only run it on a network you own. Re-run with --allow-destructive to confirm.")
		return ExitUsage
	}

	who := "every client"
	if *client != "" {
		who = *client
	}
	fmt.Fprintf(a.Stderr, "Sending deauth frames at %s (%s) via %s for %s...\n", *bssid, who, *iface, *duration)

	d := deauth.Deauther{Runner: a.DeauthRunner}
	sum, err := d.Run(ctx, deauth.Request{
		Interface: *iface,
		BSSID:     *bssid,
		Client:    *client,
		Duration:  *duration,
	})
	if err != nil {
		fmt.Fprintln(a.Stderr, "error:", err)
		return ExitError
	}
	fmt.Fprintf(a.Stdout, "Done. Sent deauth frames at %s (%s) for %s via %s.\n", *bssid, who, sum.Ran.Round(time.Second), *iface)
	return ExitOK
}
