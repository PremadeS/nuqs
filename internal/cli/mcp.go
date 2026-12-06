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
	if *allowDestructive {
		rt.StepExec = redteam.NewLiveStepExecutor()
	}
	rm := remediate.New(st, ap, a.Checks)
	srv := mcp.New(mcp.Config{
		Version:   a.Version,
		Store:     st,
		Approve:   ap,
		Redteam:   rt,
		Remediate: rm,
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
