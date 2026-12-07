// Lets the MCP scan.* tools run and save scans through the shared tools.Service.

package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/nuqs-org/nuqs/internal/mcp"
	"github.com/nuqs-org/nuqs/internal/nmap"
	"github.com/nuqs-org/nuqs/internal/store"
	"github.com/nuqs-org/nuqs/internal/tools"
)

// mcpScanner runs scans for the MCP scan.* tools with the same tools.Service,
// checks and store the CLI uses, then saves the result through the server's
// already-open store handle and returns the new scan's summary.
type mcpScanner struct {
	svc  *tools.Service
	st   *store.Store
	keep int
}

// newMCPScanner builds a scanner adapter that shares st with the MCP server so
// saving a scan reuses the open store connection instead of opening a second.
func (a *App) newMCPScanner(st *store.Store) *mcpScanner {
	svc := &tools.Service{
		Version:    a.Version,
		NewRunner:  func() nmap.Runner { return a.NewRunner("") },
		Checks:     a.Checks,
		WiFiChecks: a.WiFiChecks,
		WiFiScan:   a.WiFiScan,
		WebRunner:  a.WebRunner,
		DataDir:    a.dataDir(),
		Privileged: a.Privileged,
	}
	return &mcpScanner{svc: svc, st: st, keep: store.DefaultKeep}
}

// Scan validates, runs and saves one scan. It mirrors "nuqs scan": a nil report
// is a hard failure, and a non-nil report with an error is a scan that stopped
// early but is still worth saving.
func (m *mcpScanner) Scan(ctx context.Context, p mcp.ScanParams) (mcp.ScanResult, error) {
	req := tools.ScanRequest{
		Target:    p.Target,
		Ports:     p.Ports,
		Discovery: p.Discovery,
		UDP:       p.UDP,
		PingOnly:  p.PingOnly,
		Web:       p.Web,
		WebFuzz:   p.WebFuzz,
		WebZAP:    p.WebZAP,
		WiFi:      p.WiFi,
		SSIDs:     p.SSIDs,
	}
	scan, err := m.svc.ValidateScan(req)
	if err != nil {
		return mcp.ScanResult{}, err
	}
	rep, runErr := m.svc.RunValidated(ctx, scan, nil)
	if rep == nil {
		if runErr == nil {
			runErr = errors.New("scan produced no report")
		}
		return mcp.ScanResult{}, runErr
	}

	status := store.Completed
	if ctx.Err() != nil {
		status = store.Stopped
	}
	errMsg := ""
	if runErr != nil {
		errMsg = tools.FriendlyError(runErr)
	}
	kind := "mcp"
	name := strings.Join(scan.Targets, ", ")
	if p.WiFi {
		kind = "mcp-wifi"
		if name == "" {
			name = "Wi-Fi scan"
		}
	}
	raw, _ := json.Marshal(req)
	run := &store.Run{
		Name:     name,
		Kind:     kind,
		Settings: string(raw),
		Targets:  scan.Targets,
		Status:   status,
		Error:    errMsg,
		Started:  rep.Started,
		Finished: rep.Finished,
		Report:   rep,
	}
	if len(run.Name) > 100 {
		run.Name = run.Name[:97] + "..."
	}
	if err := m.st.Save(run); err != nil {
		return mcp.ScanResult{}, err
	}
	if m.keep > 0 {
		_, _ = m.st.Prune(m.keep)
	}

	summary := fmt.Sprintf("saved scan %d (%s): %d host(s), %d finding(s), %d Wi-Fi AP(s)",
		run.ID, status, len(rep.Hosts), len(rep.Findings), len(rep.AccessPoints))
	if errMsg != "" {
		summary += "; note: " + errMsg
	}
	return mcp.ScanResult{
		ScanID:   run.ID,
		Status:   status,
		Hosts:    len(rep.Hosts),
		Findings: len(rep.Findings),
		APs:      len(rep.AccessPoints),
		Summary:  summary,
	}, nil
}
