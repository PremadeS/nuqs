// Tests for "nuqs mcp" (stdio and HTTP+SSE wiring) and "nuqs approvals" CLI commands.

package cli

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/nuqs-org/nuqs/internal/approve"
	"github.com/nuqs-org/nuqs/internal/check"
	"github.com/nuqs-org/nuqs/internal/engine"
	"github.com/nuqs-org/nuqs/internal/model"
	"github.com/nuqs-org/nuqs/internal/store"
)

func TestMCPStdioAndHTTPCommands(t *testing.T) {
	dir := t.TempDir()
	var out, errBuf bytes.Buffer
	in := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}` + "\n" +
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}` + "\n")

	app := &App{
		Version: "1.0.0-test",
		Stdin:   in,
		Stdout:  &out,
		Stderr:  &errBuf,
		DataDir: dir,
		Checks:  func() []check.Check { return nil },
	}
	if code := app.Run(context.Background(), []string{"mcp", "--read-only"}); code != ExitOK {
		t.Fatalf("nuqs mcp --read-only exited %d: %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"nuqs-mcp"`) || !strings.Contains(out.String(), `"read.list_scans"`) {
		t.Fatalf("unexpected stdio output: %s", out.String())
	}

	// HTTP mode uses ListenAndServe hook cleanly.
	var gotAddr string
	var gotHandler http.Handler
	app.ListenAndServe = func(_ context.Context, addr string, h http.Handler) error {
		gotAddr = addr
		gotHandler = h
		return nil
	}
	if code := app.Run(context.Background(), []string{"mcp", "--http", "127.0.0.1:9003"}); code != ExitOK {
		t.Fatalf("nuqs mcp --http exited %d: %s", code, errBuf.String())
	}
	if gotAddr != "127.0.0.1:9003" || gotHandler == nil {
		t.Fatalf("expected HTTP server wired on 127.0.0.1:9003, got %q %v", gotAddr, gotHandler)
	}
}

func TestApprovalsCLI(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	r := &store.Run{
		Name: "Lab", Kind: "quick", Targets: []string{"10.0.0.5"}, Status: store.Completed,
		Started: time.Now().UTC(), Finished: time.Now().UTC(),
		Report: &engine.Report{Targets: []string{"10.0.0.5"}},
	}
	if err := st.Save(r); err != nil {
		t.Fatalf("Save: %v", err)
	}
	ap := approve.New(st, approve.Policy{AllowDestructive: true, Platform: "linux"})
	dec, err := ap.Authorize(approve.Request{
		ScanID: r.ID, Action: "redteam.run_step", Target: "10.0.0.5:22", DeclaredTier: model.TierRead,
	})
	if err != nil || !dec.Pending {
		t.Fatalf("Authorize: %+v, %v", dec, err)
	}
	_ = st.Close()

	runCLI := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		app := &App{Version: "test", Stdout: &out, Stderr: &errBuf, DataDir: dir}
		code := app.Run(context.Background(), args)
		return code, out.String(), errBuf.String()
	}

	code, stdout, stderr := runCLI("approvals", "list")
	if code != ExitOK || !strings.Contains(stdout, dec.Approval.ID) {
		t.Fatalf("approvals list: code=%d out=%q err=%q", code, stdout, stderr)
	}

	code, stdout, stderr = runCLI("approvals", "approve", "--by", "alice", "--reason", "verified in lab", dec.Approval.ID)
	if code != ExitOK || !strings.Contains(stdout, "approved") {
		t.Fatalf("approvals approve: code=%d out=%q err=%q", code, stdout, stderr)
	}

	code, stdout, stderr = runCLI("approvals", "list", "--all", "--json")
	if code != ExitOK || !strings.Contains(stdout, `"approved"`) {
		t.Fatalf("approvals list --all --json: code=%d out=%q err=%q", code, stdout, stderr)
	}

	code, stdout, stderr = runCLI("approvals", "audit", "-n", "10")
	if code != ExitOK || !strings.Contains(stdout, "redteam.run_step") {
		t.Fatalf("approvals audit: code=%d out=%q err=%q", code, stdout, stderr)
	}
}
