// The "nuqs approvals" CLI fallback for reviewing pending MCP approvals and
// reading the append-only audit log.

package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os/user"
	"text/tabwriter"

	"github.com/nuqs-org/nuqs/internal/approve"
	"github.com/nuqs-org/nuqs/internal/model"
	"github.com/nuqs-org/nuqs/internal/store"
)

const approvalsUsage = `Usage:
  nuqs approvals list [--all] [--json]               list pending (or all) approvals
  nuqs approvals approve <id> [--reason text]        approve a pending MCP action
  nuqs approvals deny <id> [--reason text]           deny a pending MCP action
  nuqs approvals audit [-n 50] [--json]              show the append-only MCP audit log
`

func (a *App) approvalsCmd(args []string) int {
	if len(args) == 0 {
		return a.approvalsList(nil)
	}
	switch args[0] {
	case "list":
		return a.approvalsList(args[1:])
	case "approve":
		return a.approvalsDecide(true, args[1:])
	case "deny":
		return a.approvalsDecide(false, args[1:])
	case "audit":
		return a.approvalsAudit(args[1:])
	case "-h", "--help", "help":
		fmt.Fprint(a.Stdout, approvalsUsage)
		return ExitOK
	default:
		fmt.Fprintf(a.Stderr, "unknown approvals subcommand %q\n\n%s", args[0], approvalsUsage)
		return ExitUsage
	}
}

func (a *App) approvalsList(args []string) int {
	fs := flag.NewFlagSet("approvals list", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	all := fs.Bool("all", false, "show decided and executed approvals too")
	asJSON := fs.Bool("json", false, "print as JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitUsage
	}
	st, err := store.Open(a.dataDir())
	if err != nil {
		fmt.Fprintln(a.Stderr, "error:", err)
		return ExitError
	}
	defer func() { _ = st.Close() }()

	status := model.ApprovalPending
	if *all {
		status = ""
	}
	ap := approve.New(st, approve.Policy{})
	list, err := ap.ListApprovals(status, 100)
	if err != nil {
		fmt.Fprintln(a.Stderr, "error:", err)
		return ExitError
	}
	if *asJSON {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(list)
		return ExitOK
	}
	if len(list) == 0 {
		fmt.Fprintln(a.Stdout, "No pending approvals.")
		return ExitOK
	}
	tw := tabwriter.NewWriter(a.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tSTATUS\tTIER\tACTION\tTARGET\tREVERSIBILITY")
	for _, it := range list {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", it.ID, it.Status, it.EffectiveTier, it.Action, it.Target, it.Reversibility)
	}
	_ = tw.Flush()
	return ExitOK
}

func (a *App) approvalsDecide(allow bool, args []string) int {
	verb := "deny"
	if allow {
		verb = "approve"
	}
	fs := flag.NewFlagSet("approvals "+verb, flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	reason := fs.String("reason", "", "optional explanation recorded in the audit log")
	by := fs.String("by", "", "operator name (defaults to OS username)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitUsage
	}
	if fs.NArg() != 1 {
		fmt.Fprintf(a.Stderr, "Usage: nuqs approvals %s <id> [--reason text]\n", verb)
		return ExitUsage
	}
	actor := *by
	if actor == "" {
		if u, err := user.Current(); err == nil && u.Username != "" {
			actor = u.Username
		} else {
			actor = "cli-operator"
		}
	}

	st, err := store.Open(a.dataDir())
	if err != nil {
		fmt.Fprintln(a.Stderr, "error:", err)
		return ExitError
	}
	defer func() { _ = st.Close() }()

	ap := approve.New(st, approve.Policy{})
	decided, err := ap.Decide(fs.Arg(0), actor, allow, *reason)
	if err != nil {
		fmt.Fprintln(a.Stderr, "error:", err)
		return ExitError
	}
	fmt.Fprintf(a.Stdout, "%s %s (%s on %s) by %s\n", decided.ID, decided.Status, decided.Action, decided.Target, decided.DecidedBy)
	return ExitOK
}

func (a *App) approvalsAudit(args []string) int {
	fs := flag.NewFlagSet("approvals audit", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	limit := fs.Int("n", 50, "how many recent audit entries to show")
	asJSON := fs.Bool("json", false, "print as JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitUsage
	}
	st, err := store.Open(a.dataDir())
	if err != nil {
		fmt.Fprintln(a.Stderr, "error:", err)
		return ExitError
	}
	defer func() { _ = st.Close() }()

	ap := approve.New(st, approve.Policy{})
	entries, err := ap.ListAudit(*limit)
	if err != nil {
		fmt.Fprintln(a.Stderr, "error:", err)
		return ExitError
	}
	if *asJSON {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(entries)
		return ExitOK
	}
	if len(entries) == 0 {
		fmt.Fprintln(a.Stdout, "No audit entries recorded yet.")
		return ExitOK
	}
	tw := tabwriter.NewWriter(a.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tTIME\tACTOR\tTOOL\tTIER\tOUTCOME\tDETAIL")
	for _, e := range entries {
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\t%s\n", e.ID, e.Timestamp.UTC().Format("2006-01-02T15:04:05Z"), e.Actor, e.Tool, e.EffectiveTier, e.Outcome, e.Detail)
	}
	_ = tw.Flush()
	return ExitOK
}
