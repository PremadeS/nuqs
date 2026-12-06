// Tests for the MCP server over stdio, Streamable HTTP, and HTTP+SSE across
// read, redteam, and remediate namespaces.

package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/nuqs-org/nuqs/internal/approve"
	"github.com/nuqs-org/nuqs/internal/check"
	"github.com/nuqs-org/nuqs/internal/engine"
	"github.com/nuqs-org/nuqs/internal/model"
	"github.com/nuqs-org/nuqs/internal/redteam"
	"github.com/nuqs-org/nuqs/internal/remediate"
	"github.com/nuqs-org/nuqs/internal/store"
)

type stubCheck struct {
	info check.Info
	vuln bool
}

func (c *stubCheck) Info() check.Info { return c.info }
func (c *stubCheck) Run(_ context.Context, _ check.Target) (*check.Result, error) {
	if c.vuln {
		return &check.Result{Evidence: "open service answered without auth"}, nil
	}
	return nil, nil
}

func setupMCP(t *testing.T, policy approve.Policy) (*Server, *approve.Service, *stubCheck, int64, int64, string) {
	t.Helper()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	fid := model.FindingID("10.0.0.5", "redis-no-auth", 6379, "tcp")
	netRun := &store.Run{
		Name:     "Lab",
		Kind:     "quick",
		Targets:  []string{"10.0.0.0/24"},
		Status:   store.Completed,
		Started:  time.Now().UTC(),
		Finished: time.Now().UTC(),
		Report: &engine.Report{
			Targets: []string{"10.0.0.0/24"},
			Hosts:   []model.Host{{Address: "10.0.0.5", Services: []model.Service{{Port: 6379, Protocol: "tcp", Name: "redis"}}}},
			Findings: []model.Finding{
				{
					ID:          fid,
					CheckID:     "redis-no-auth",
					Title:       "Redis without auth",
					Severity:    model.High,
					Confidence:  model.Inferred,
					Host:        "10.0.0.5",
					Port:        6379,
					Protocol:    "tcp",
					Evidence:    "version match",
					Fix:         "Enable requirepass",
					Remediation: "Enable Redis auth",
				},
			},
		},
	}
	if err := st.Save(netRun); err != nil {
		t.Fatalf("Save netRun: %v", err)
	}
	wifiRun := &store.Run{
		Name:     "Wi-Fi",
		Kind:     "wifi",
		Targets:  []string{"LabAP"},
		Status:   store.Completed,
		Started:  time.Now().UTC(),
		Finished: time.Now().UTC(),
		Report: &engine.Report{
			Targets: []string{"LabAP"},
			AccessPoints: []model.AccessPoint{
				{SSID: "LabAP", BSSID: "AA:BB:CC:DD:EE:01", Channel: 6, Band: "2.4 GHz", Security: "WPA2 Personal", PMF: model.PMFNone},
				{SSID: "LockedAP", BSSID: "AA:BB:CC:DD:EE:02", Channel: 36, Band: "5 GHz", Security: "WPA3 Personal", PMF: model.PMFRequired},
			},
		},
	}
	if err := st.Save(wifiRun); err != nil {
		t.Fatalf("Save wifiRun: %v", err)
	}

	chk := &stubCheck{
		info: check.Info{ID: "redis-no-auth", Title: "Redis no auth", Description: "Open Redis", Severity: model.High, Fix: "Enable requirepass", Ports: []int{6379}},
		vuln: true,
	}
	ap := approve.New(st, policy)
	chks := func() []check.Check { return []check.Check{chk} }
	rt := redteam.New(st, ap, chks)
	rm := remediate.New(st, ap, chks)
	srv := New(Config{Version: "test", Store: st, Approve: ap, Redteam: rt, Remediate: rm})
	return srv, ap, chk, netRun.ID, wifiRun.ID, fid
}

func callTool(t *testing.T, srv *Server, name string, args map[string]any) CallToolResult {
	t.Helper()
	req := map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params":  map[string]any{"name": name, "arguments": args},
	}
	b, _ := json.Marshal(req)
	out, ok := srv.HandleMessage(context.Background(), b)
	if !ok {
		t.Fatalf("expected response for %s", name)
	}
	var env struct {
		Result CallToolResult `json:"result"`
		Error  *rpcError      `json:"error"`
	}
	if err := json.Unmarshal(out, &env); err != nil {
		t.Fatalf("unmarshal response for %s: %v", name, err)
	}
	if env.Error != nil {
		t.Fatalf("unexpected RPC error for %s: %+v", name, env.Error)
	}
	return env.Result
}

func TestStdioEndToEndLifecycle(t *testing.T) {
	srv, ap, chk, scanID, wifiID, fid := setupMCP(t, approve.Policy{AllowDestructive: true, AllowApply: true, Platform: "linux"})

	// Stdio initialize + notification + ping + tools/list.
	in := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
	}, "\n") + "\n"
	var out bytes.Buffer
	if err := srv.ServeStdio(context.Background(), strings.NewReader(in), &out); err != nil {
		t.Fatalf("ServeStdio: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 JSON-RPC responses (notification skipped), got %d: %s", len(lines), out.String())
	}

	// Read namespace tools.
	for _, tc := range []struct {
		name string
		args map[string]any
	}{
		{"read.list_scans", map[string]any{"limit": 10}},
		{"read.get_scan", map[string]any{"scan_id": scanID}},
		{"read.list_hosts", map[string]any{"scan_id": scanID}},
		{"read.get_host", map[string]any{"scan_id": scanID, "address": "10.0.0.5"}},
		{"read.list_findings", map[string]any{"scan_id": scanID, "severity": "high"}},
		{"read.get_finding", map[string]any{"scan_id": scanID, "finding_id": fid}},
		{"read.list_wifi_aps", map[string]any{"scan_id": wifiID}},
		{"redteam.list_techniques", map[string]any{}},
	} {
		res := callTool(t, srv, tc.name, tc.args)
		if res.IsError {
			t.Fatalf("%s returned error: %s", tc.name, res.Content[0].Text)
		}
	}

	// Redteam verify_finding confirms Redis exposure.
	vRes := callTool(t, srv, "redteam.verify_finding", map[string]any{"scan_id": scanID, "finding_id": fid})
	if vRes.IsError || !strings.Contains(vRes.Content[0].Text, `"confirmed"`) {
		t.Fatalf("verify_finding: %+v", vRes)
	}

	// Redteam RF on PMF-required AP is refused.
	rfBlocked := callTool(t, srv, "redteam.start_rf_check", map[string]any{"scan_id": wifiID, "bssid": "AA:BB:CC:DD:EE:02", "duration_seconds": 5})
	if !rfBlocked.IsError || !strings.Contains(rfBlocked.Content[0].Text, "PMF") {
		t.Fatalf("expected PMF refusal, got %+v", rfBlocked)
	}

	// Remediate propose -> apply (pending) -> poll read.get_approval -> approve -> apply -> verify_fix.
	prop := callTool(t, srv, "remediate.propose_plan", map[string]any{"scan_id": scanID, "finding_id": fid})
	if prop.IsError {
		t.Fatalf("propose_plan error: %s", prop.Content[0].Text)
	}
	var propObj struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal([]byte(prop.Content[0].Text), &propObj)

	pend := callTool(t, srv, "remediate.apply_plan", map[string]any{"plan_id": propObj.ID})
	if pend.IsError || !strings.Contains(pend.Content[0].Text, `"pending": true`) {
		t.Fatalf("apply_plan expected pending: %s", pend.Content[0].Text)
	}
	var pendObj struct {
		Approval struct {
			ID string `json:"id"`
		} `json:"approval"`
	}
	_ = json.Unmarshal([]byte(pend.Content[0].Text), &pendObj)

	poll := callTool(t, srv, "read.get_approval", map[string]any{"approval_id": pendObj.Approval.ID})
	if poll.IsError || !strings.Contains(poll.Content[0].Text, `"pending"`) {
		t.Fatalf("get_approval: %s", poll.Content[0].Text)
	}
	_, _ = ap.Decide(pendObj.Approval.ID, "operator", true, "approved")

	applied := callTool(t, srv, "remediate.apply_plan", map[string]any{"plan_id": propObj.ID, "approval_id": pendObj.Approval.ID})
	if applied.IsError || !strings.Contains(applied.Content[0].Text, `"applied"`) {
		t.Fatalf("apply_plan after approval: %s", applied.Content[0].Text)
	}

	chk.vuln = false
	verified := callTool(t, srv, "remediate.verify_fix", map[string]any{"plan_id": propObj.ID})
	if verified.IsError || !strings.Contains(verified.Content[0].Text, `"verified": true`) {
		t.Fatalf("verify_fix: %s", verified.Content[0].Text)
	}

	rep := callTool(t, srv, "redteam.get_report", map[string]any{"scan_id": scanID})
	if rep.IsError || !strings.Contains(rep.Content[0].Text, "remediations") {
		t.Fatalf("get_report: %s", rep.Content[0].Text)
	}
	aud := callTool(t, srv, "read.list_audit", map[string]any{"limit": 20})
	if aud.IsError {
		t.Fatalf("list_audit: %s", aud.Content[0].Text)
	}

	// Also exercise redteam.submit_plan, redteam.run_step, redteam.record_verdict, redteam.stop_rf_check, remediate.list_plans, and RPC error paths.
	planRes := callTool(t, srv, "redteam.submit_plan", map[string]any{
		"scan_id":    scanID,
		"finding_id": fid,
		"summary":    "Verify Redis",
		"steps":      []map[string]any{{"action": "custom.step", "target": "10.0.0.5:6379"}},
	})
	if planRes.IsError {
		t.Fatalf("submit_plan: %s", planRes.Content[0].Text)
	}
	var planObj struct {
		Attempt struct {
			ID string `json:"id"`
		} `json:"attempt"`
	}
	_ = json.Unmarshal([]byte(planRes.Content[0].Text), &planObj)

	stepPend := callTool(t, srv, "redteam.run_step", map[string]any{
		"scan_id": scanID, "finding_id": fid, "plan_id": planObj.Attempt.ID,
		"action": "custom.step", "target": "10.0.0.5:6379",
	})
	if stepPend.IsError || !strings.Contains(stepPend.Content[0].Text, `"pending": true`) {
		t.Fatalf("run_step pending: %s", stepPend.Content[0].Text)
	}

	recV := callTool(t, srv, "redteam.record_verdict", map[string]any{
		"scan_id": scanID, "finding_id": fid, "verdict": "exposed", "reason": "stopped at safety boundary",
	})
	if recV.IsError {
		t.Fatalf("record_verdict: %s", recV.Content[0].Text)
	}

	stopRF := callTool(t, srv, "redteam.stop_rf_check", map[string]any{"attempt_id": "rf-none"})
	if !stopRF.IsError {
		t.Fatal("expected error stopping nonexistent RF run")
	}

	listRem := callTool(t, srv, "remediate.list_plans", map[string]any{"scan_id": scanID})
	if listRem.IsError || !strings.Contains(listRem.Content[0].Text, propObj.ID) {
		t.Fatalf("remediate.list_plans: %s", listRem.Content[0].Text)
	}

	// JSON-RPC error cases: parse error, wrong version, missing method, unknown method, unknown tool.
	for _, raw := range []string{
		`{bad json`,
		`{"jsonrpc":"1.0","id":1,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":1}`,
		`{"jsonrpc":"2.0","id":1,"method":"nope"}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"does.not.exist"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":"bad"}`,
	} {
		resp, ok := srv.HandleMessage(context.Background(), []byte(raw))
		if !ok || !strings.Contains(string(resp), `"error"`) {
			t.Errorf("expected RPC error for %s, got %s", raw, resp)
		}
	}
}

func TestReadOnlyPolicyAndHTTPTransports(t *testing.T) {
	srv, _, _, scanID, _, fid := setupMCP(t, approve.Policy{ReadOnly: true})

	// Non-read tools hidden from tools/list and refused on direct call.
	for _, tool := range srv.Tools() {
		if tool.Name == "redteam.verify_finding" || tool.Name == "redteam.run_step" {
			t.Fatalf("non-read tool %s exposed in read-only mode", tool.Name)
		}
	}
	res := callTool(t, srv, "redteam.verify_finding", map[string]any{"scan_id": scanID, "finding_id": fid})
	if !res.IsError || !strings.Contains(res.Content[0].Text, "read-only") {
		t.Fatalf("expected read-only refusal, got %+v", res)
	}

	// Test HTTP /health, /mcp (Streamable HTTP), and /sse + /message in-memory via ResponseRecorder / pipes.
	h := srv.HTTPHandler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"nuqs-mcp"`) {
		t.Fatalf("GET /health = %d %s", rec.Code, rec.Body.String())
	}

	// Streamable HTTP POST /mcp
	body := `{"jsonrpc":"2.0","id":7,"method":"tools/list"}`
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body)))
	if rec2.Code != http.StatusOK || !strings.Contains(rec2.Body.String(), `"read.list_scans"`) {
		t.Fatalf("POST /mcp = %d %s", rec2.Code, rec2.Body.String())
	}

	// SSE transport test using a cancellable context and streaming writer (no TCP socket needed in sandbox).
	sseCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pr, pw := newSyncPipe()
	req := httptest.NewRequest(http.MethodGet, "/sse", nil).WithContext(sseCtx)
	done := make(chan struct{})
	go func() {
		h.ServeHTTP(pw, req)
		_ = pw.pw.Close()
		close(done)
	}()

	reader := bufio.NewReader(pr)
	evLine, err := reader.ReadString('\n')
	if err != nil || !strings.HasPrefix(evLine, "event: endpoint") {
		t.Fatalf("expected endpoint event, got %q (%v)", evLine, err)
	}
	dataLine, err := reader.ReadString('\n')
	if err != nil || !strings.HasPrefix(dataLine, "data: /message?session=") {
		t.Fatalf("expected endpoint URL, got %q (%v)", dataLine, err)
	}
	_, _ = reader.ReadString('\n') // blank line
	endpoint := strings.TrimSpace(strings.TrimPrefix(dataLine, "data: "))

	msgRec := httptest.NewRecorder()
	h.ServeHTTP(msgRec, httptest.NewRequest(http.MethodPost, endpoint, strings.NewReader(`{"jsonrpc":"2.0","id":9,"method":"ping"}`)))
	if msgRec.Code != http.StatusAccepted {
		t.Fatalf("POST %s = %d", endpoint, msgRec.Code)
	}
	msgEvent, _ := reader.ReadString('\n')
	msgData, _ := reader.ReadString('\n')
	if !strings.HasPrefix(msgEvent, "event: message") || !strings.Contains(msgData, `"id":9`) {
		t.Fatalf("unexpected SSE message: %q %q", msgEvent, msgData)
	}
	cancel()
	<-done
}

type syncPipeWriter struct {
	header http.Header
	pw     *io.PipeWriter
}

func newSyncPipe() (*io.PipeReader, *syncPipeWriter) {
	pr, pw := io.Pipe()
	return pr, &syncPipeWriter{header: http.Header{}, pw: pw}
}

func (s *syncPipeWriter) Header() http.Header         { return s.header }
func (s *syncPipeWriter) Write(p []byte) (int, error) { return s.pw.Write(p) }
func (s *syncPipeWriter) WriteHeader(int)             {}
func (s *syncPipeWriter) Flush()                      {}

type fakeWebRunner struct {
	nucleiJSONL string
}

func (f fakeWebRunner) LookPath(name string) (string, error) { return "/usr/bin/" + name, nil }

func (f fakeWebRunner) Run(_ context.Context, name string, _ []string, _ io.Reader, stdout io.Writer) error {
	if name == "nuclei" && stdout != nil {
		_, _ = io.WriteString(stdout, f.nucleiJSONL)
	}
	return nil
}

func TestMCPWebScanTools(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	run := &store.Run{
		Name:     "Web lab",
		Kind:     "web",
		Targets:  []string{"10.0.0.5"},
		Status:   store.Completed,
		Started:  time.Now().UTC(),
		Finished: time.Now().UTC(),
		Report: &engine.Report{
			Hosts: []model.Host{
				{
					Address: "10.0.0.5",
					Services: []model.Service{
						{Port: 8080, Protocol: "tcp", Name: "http"},
					},
				},
			},
		},
	}
	if err := st.Save(run); err != nil {
		t.Fatalf("Save: %v", err)
	}

	nucleiLine := `{"template-id":"git-config","info":{"name":"Exposed Git Config","severity":"medium","description":"Git config exposed"},"matched-at":"http://10.0.0.5:8080/.git/config"}` + "\n"
	ap := approve.New(st, approve.Policy{AllowDestructive: false})
	rt := redteam.New(st, ap, func() []check.Check { return nil })
	rt.WebRunner = fakeWebRunner{nucleiJSONL: nucleiLine}
	srv := New(Config{Version: "test", Store: st, Approve: ap, Redteam: rt})

	// 1. read.list_web_targets discovers the saved HTTP server.
	res := callTool(t, srv, "read.list_web_targets", map[string]any{"scan_id": run.ID})
	if res.IsError || !strings.Contains(res.Content[0].Text, "http://10.0.0.5:8080") {
		t.Fatalf("read.list_web_targets unexpected: %+v", res)
	}

	// 2. redteam.run_web_tests (safe Nuclei only) succeeds and returns the finding.
	res = callTool(t, srv, "redteam.run_web_tests", map[string]any{"scan_id": run.ID})
	if res.IsError || !strings.Contains(res.Content[0].Text, "Exposed Git Config") {
		t.Fatalf("redteam.run_web_tests safe failed: %+v", res)
	}

	// 3. redteam.run_web_tests with fuzz=true is refused when AllowDestructive=false.
	res = callTool(t, srv, "redteam.run_web_tests", map[string]any{"scan_id": run.ID, "fuzz": true})
	if !res.IsError {
		t.Fatalf("expected fuzz=true to be refused without --allow-destructive, got %+v", res)
	}

	// 4. Out-of-scope target is refused.
	res = callTool(t, srv, "redteam.run_web_tests", map[string]any{"scan_id": run.ID, "target": "http://192.168.99.99"})
	if !res.IsError {
		t.Fatalf("expected out-of-scope target to be refused, got %+v", res)
	}
}
