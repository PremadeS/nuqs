// The "nuqs mcp" command: exposes Nuqs as an MCP server over stdio or HTTP+SSE.

package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/nuqs-org/nuqs/internal/approve"
	"github.com/nuqs-org/nuqs/internal/mcp"
	"github.com/nuqs-org/nuqs/internal/redteam"
	"github.com/nuqs-org/nuqs/internal/remediate"
	"github.com/nuqs-org/nuqs/internal/store"
)

func (a *App) mcpCmd(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	httpAddr := fs.String("http", "", "serve MCP over HTTP+SSE and /mcp on this address instead of stdio (e.g. 127.0.0.1:9003)")
	readOnly := fs.Bool("read-only", false, "expose only read tools with zero side effects")
	allowDestructive := fs.Bool("allow-destructive", false, "permit human-gated destructive and RF verification steps (still requires approval for every step)")
	allowApply := fs.Bool("allow-apply", false, "permit human-gated defensive remediation apply steps")
	requireActiveApproval := fs.Bool("require-active-approval", false, "also require human approval before non-destructive active checks")
	approvalWait := fs.Duration("approval-wait", 10*time.Minute, "block gated tool calls up to this long waiting for human approval or denial (0 disables blocking)")
	rfIface := fs.String("rf-iface", os.Getenv("NUQS_RF_IFACE"), "Wi-Fi interface for live RF/deauth (e.g. wlan0); without it an approved RF check only dry-runs")
	rfManageMonitor := fs.Bool("rf-manage-monitor", true, "switch --rf-iface into monitor mode for each approved RF check and restore managed mode after; set false if the interface is already a dedicated monitor interface")
	fs.Usage = func() {
		fmt.Fprintln(a.Stderr, "Usage: nuqs mcp [flags]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(a.Stderr, "unexpected argument %q\n", fs.Arg(0))
		fs.Usage()
		return ExitUsage
	}

	st, err := store.Open(a.dataDir())
	if err != nil {
		fmt.Fprintln(a.Stderr, "error:", err)
		return ExitError
	}
	defer func() { _ = st.Close() }()

	policy := approve.Policy{
		ReadOnly:                 *readOnly,
		AllowDestructive:         *allowDestructive,
		AllowApply:               *allowApply,
		RequireApprovalForActive: *requireActiveApproval,
		ApprovalWaitTimeout:      *approvalWait,
	}
	ap := approve.New(st, policy)
	rt := redteam.New(st, ap, a.Checks)
	rm := remediate.New(st, ap, a.Checks)
	// Behind --allow-destructive, approved gated steps execute for real instead
	// of dry-running: live protocol-level steps always, and live RF/deauth when
	// the operator also names a monitor-mode interface. Approval, scope, tier,
	// PMF, duration, and audit gates in approve/redteam still apply to each run.
	if *allowDestructive {
		rt.StepExec = redteam.NewLiveStepExecutor()
		if *rfIface != "" {
			rt.RFExec = redteam.NewLiveRFExecutor(*rfIface, *rfManageMonitor, a.DeauthRunner)
		} else {
			fmt.Fprintln(a.Stderr, "note: --rf-iface not set, so an approved RF/deauth check will only dry-run (no frames transmitted).")
		}
	}
	// Behind --allow-apply or --allow-destructive, an approved remediation plan
	// runs its commands on the local host instead of dry-running.
	if *allowApply || *allowDestructive {
		rm.Applier = remediate.NewLiveApplier()
	}
	srv := mcp.New(mcp.Config{
		Version:   a.Version,
		Store:     st,
		Approve:   ap,
		Redteam:   rt,
		Remediate: rm,
		Scanner:   a.newMCPScanner(st),
	})

	if *httpAddr != "" {
		fmt.Fprintf(a.Stderr, "Nuqs MCP HTTP+SSE server listening on http://%s (SSE: /sse, Streamable HTTP: /mcp)\n", *httpAddr)
		listen := a.ListenAndServe
		if listen == nil {
			listen = defaultListenAndServe
		}
		if err := listen(ctx, *httpAddr, srv.HTTPHandler()); err != nil {
			fmt.Fprintln(a.Stderr, "error: MCP HTTP server terminated:", err)
			return ExitError
		}
		return ExitOK
	}

	in := a.Stdin
	if in == nil {
		in = os.Stdin
	}
	if err := srv.ServeStdio(ctx, in, a.Stdout); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(a.Stderr, "error: MCP stdio server:", err)
		return ExitError
	}
	return ExitOK
}
