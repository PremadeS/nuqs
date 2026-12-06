// Tests for the Approvals web page, approve/deny endpoints, and scan
// verification report views and exports.

package web

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/nuqs-org/nuqs/internal/approve"
	"github.com/nuqs-org/nuqs/internal/check"
	"github.com/nuqs-org/nuqs/internal/engine"
	"github.com/nuqs-org/nuqs/internal/model"
	"github.com/nuqs-org/nuqs/internal/store"
	"github.com/nuqs-org/nuqs/internal/tools"
)

func TestApprovalsAndVerificationPages(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	fid := model.FindingID("10.0.0.5", "redis-no-auth", 6379, "tcp")
	run := &store.Run{
		Name:     "Lab verification scan",
		Kind:     "quick",
		Targets:  []string{"10.0.0.5"},
		Status:   store.Completed,
		Started:  time.Now().UTC(),
		Finished: time.Now().UTC(),
		Report: &engine.Report{
			Targets: []string{"10.0.0.5"},
			Hosts:   []model.Host{{Address: "10.0.0.5", Services: []model.Service{{Port: 6379, Protocol: "tcp", Name: "redis"}}}},
			Findings: []model.Finding{
				{
					ID:             fid,
					CheckID:        "redis-no-auth",
					Title:          "Redis without auth",
					Severity:       model.High,
					Confidence:     model.Confirmed,
					Host:           "10.0.0.5",
					Port:           6379,
					Protocol:       "tcp",
					Evidence:       "+PONG",
					Fix:            "Set requirepass",
					Exploitability: model.VerdictConfirmed,
				},
			},
		},
	}
	if err := st.Save(run); err != nil {
		t.Fatalf("Save run: %v", err)
	}

	ap := approve.New(st, approve.Policy{AllowDestructive: true, Platform: "linux"})
	dec, err := ap.Authorize(approve.Request{
		ScanID:       run.ID,
		FindingID:    fid,
		Action:       "redteam.run_step",
		Target:       "10.0.0.5:6379",
		DeclaredTier: model.TierRead,
	})
	if err != nil || !dec.Pending {
		t.Fatalf("expected pending approval, got %+v, %v", dec, err)
	}

	_ = st.SaveVerdict(&model.Verdict{
		ScanID:           run.ID,
		FindingID:        fid,
		Verdict:          model.VerdictConfirmed,
		Reason:           "Verified directly",
		Confidence:       model.Confirmed,
		OriginalSeverity: model.High,
		AdjustedSeverity: model.High,
	})

	svc := &tools.Service{Version: "test", DataDir: t.TempDir(), Checks: func() []check.Check { return nil }}
	scans := &tools.Scans{Service: svc, Store: st}
	if err := scans.Load(); err != nil {
		t.Fatalf("Load scans: %v", err)
	}
	h, err := New(svc, scans, "127.0.0.1:9002")
	if err != nil {
		t.Fatalf("web.New: %v", err)
	}
	h.Approve = ap
	h.Store = st

	// GET /approvals shows pending request and audit log.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/approvals", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), dec.Approval.ID) {
		t.Fatalf("GET /approvals = %d, missing %s", rec.Code, dec.Approval.ID)
	}

	// POST /approvals/{id}/approve transitions it to approved.
	form := url.Values{"reason": {"looks safe for lab"}}
	req := httptest.NewRequest(http.MethodPost, "/approvals/"+dec.Approval.ID+"/approve", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req)
	if rec2.Code != http.StatusSeeOther {
		t.Fatalf("POST approve = %d, want 303", rec2.Code)
	}
	gotAp, _ := ap.GetApproval(dec.Approval.ID)
	if gotAp.Status != model.ApprovalApproved {
		t.Fatalf("approval status = %s, want approved", gotAp.Status)
	}

	// Verification report page, HTML download, and JSON download.
	scanID := strconv.FormatInt(run.ID, 10)
	for _, tc := range []struct {
		path string
		want string
	}{
		{"/scans/" + scanID + "/report/verification", "Verified directly"},
		{"/scans/" + scanID + "/report/verification.html", "Nuqs verification"},
		{"/scans/" + scanID + "/report/verification.json", `"verdict": "confirmed"`},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), tc.want) {
			t.Fatalf("GET %s = %d, expected %q", tc.path, w.Code, tc.want)
		}
	}

	// Partial endpoint renders live approvals body.
	partW := httptest.NewRecorder()
	h.ServeHTTP(partW, httptest.NewRequest(http.MethodGet, "/partials/approvals", nil))
	if partW.Code != http.StatusOK || !strings.Contains(partW.Body.String(), `id="approvalsBody"`) {
		t.Fatalf("GET /partials/approvals = %d, missing approvalsBody", partW.Code)
	}

	// SSE endpoint streams initial count and pushes updates immediately when a new approval arrives.
	sseCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pr, pw := io.Pipe()
	sw := &approvalSSEWriter{header: http.Header{}, pw: pw}
	done := make(chan struct{})
	go func() {
		h.ServeHTTP(sw, httptest.NewRequest(http.MethodGet, "/approvals/events", nil).WithContext(sseCtx))
		_ = pw.Close()
		close(done)
	}()

	reader := bufio.NewReader(pr)
	ev1, err := reader.ReadString('\n')
	data1, _ := reader.ReadString('\n')
	_, _ = reader.ReadString('\n')
	if err != nil || !strings.HasPrefix(ev1, "event: approvals") || !strings.Contains(data1, `"pending":0`) {
		t.Fatalf("unexpected initial SSE: %q %q (%v)", ev1, data1, err)
	}

	// Create a new pending approval; SSE should emit pending:1 right away.
	if _, err := ap.Authorize(approve.Request{
		ScanID:       run.ID,
		Action:       "redteam.run_step",
		Target:       "10.0.0.5:6379",
		DeclaredTier: model.TierDestructive,
	}); err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	ev2, err := reader.ReadString('\n')
	data2, _ := reader.ReadString('\n')
	if err != nil || !strings.HasPrefix(ev2, "event: approvals") || !strings.Contains(data2, `"pending":1`) {
		t.Fatalf("unexpected updated SSE: %q %q (%v)", ev2, data2, err)
	}
	cancel()
	<-done
}

type approvalSSEWriter struct {
	header http.Header
	pw     *io.PipeWriter
}

func (w *approvalSSEWriter) Header() http.Header         { return w.header }
func (w *approvalSSEWriter) Write(p []byte) (int, error) { return w.pw.Write(p) }
func (w *approvalSSEWriter) WriteHeader(int)             {}
func (w *approvalSSEWriter) Flush()                      {}
