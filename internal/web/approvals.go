// Web UI handlers for human-in-the-loop MCP approvals, audit log, and
// scan verification/pen-test reports.

package web

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/nuqs-org/nuqs/internal/approve"
	"github.com/nuqs-org/nuqs/internal/auth"
	"github.com/nuqs-org/nuqs/internal/model"
	"github.com/nuqs-org/nuqs/internal/output"
	"github.com/nuqs-org/nuqs/internal/store"
)

type approvalsData struct {
	Pending []model.Approval
	Recent  []model.Approval
	Audit   []model.AuditEntry
}

func (h *Handler) backingStore() *store.Store {
	if h.Store != nil {
		return h.Store
	}
	if h.Approve != nil && h.Approve.Store != nil {
		return h.Approve.Store
	}
	if h.Scans != nil && h.Scans.Store != nil {
		return h.Scans.Store
	}
	return nil
}

func (h *Handler) approvalService() *approve.Service {
	if h.Approve != nil {
		return h.Approve
	}
	if st := h.backingStore(); st != nil {
		return approve.New(st, approve.Policy{})
	}
	return nil
}

func (h *Handler) loadApprovalsData() approvalsData {
	data := approvalsData{}
	if ap := h.approvalService(); ap != nil {
		pending, _ := ap.ListApprovals(model.ApprovalPending, 100)
		all, _ := ap.ListApprovals("", 50)
		audit, _ := ap.ListAudit(50)
		data.Pending = pending
		for _, a := range all {
			if a.Status != model.ApprovalPending {
				data.Recent = append(data.Recent, a)
			}
		}
		data.Audit = audit
	}
	return data
}

func (h *Handler) approvalsPage(w http.ResponseWriter, r *http.Request) {
	h.render(w, r, "approvals.html", page{
		Title:  "Approvals",
		Nav:    "approvals",
		Crumbs: []crumb{{Label: "Approvals"}},
		Data:   h.loadApprovalsData(),
	})
}

func (h *Handler) approvalsPartial(w http.ResponseWriter, _ *http.Request) {
	var buf bytes.Buffer
	if err := h.parts.ExecuteTemplate(&buf, "approvals_body.html", h.loadApprovalsData()); err != nil {
		http.Error(w, "template error", http.StatusInternalServerError)
		return
	}
	writeHTML(w, buf.Bytes())
}

type approvalsSnapshot struct {
	Pending int    `json:"pending"`
	Sig     string `json:"sig"`
}

func (h *Handler) approvalsSnapshot(ap *approve.Service) approvalsSnapshot {
	if ap == nil {
		return approvalsSnapshot{}
	}
	pendingCount, _ := ap.PendingCount()
	pending, _ := ap.ListApprovals(model.ApprovalPending, 1)
	all, _ := ap.ListApprovals("", 1)
	audit, _ := ap.ListAudit(1)

	var pID, aID, aStatus string
	var aDecided int64
	var auditID int64
	if len(pending) > 0 {
		pID = pending[0].ID
	}
	if len(all) > 0 {
		aID = all[0].ID
		aStatus = string(all[0].Status)
		if !all[0].DecidedAt.IsZero() {
			aDecided = all[0].DecidedAt.UnixNano()
		}
	}
	if len(audit) > 0 {
		auditID = audit[0].ID
	}
	sig := fmt.Sprintf("%d|%s|%s|%s|%d|%d", pendingCount, pID, aID, aStatus, aDecided, auditID)
	return approvalsSnapshot{Pending: pendingCount, Sig: sig}
}

// approvalsEvents streams live approval count and state changes over SSE so
// the sidebar badge, page title, and Approvals tab update immediately when an
// MCP client submits an approval request or an operator decides one.
func (h *Handler) approvalsEvents(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	ap := h.approvalService()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	send := func(snap approvalsSnapshot) {
		b, err := json.Marshal(snap)
		if err != nil {
			return
		}
		fmt.Fprintf(w, "event: approvals\ndata: %s\n\n", b)
		flusher.Flush()
	}

	last := h.approvalsSnapshot(ap)
	send(last)

	var notifyCh <-chan struct{}
	if ap != nil {
		var unsub func()
		notifyCh, unsub = ap.Subscribe()
		defer unsub()
	}

	poll := time.NewTicker(300 * time.Millisecond)
	defer poll.Stop()
	keepalive := time.NewTicker(25 * time.Second)
	defer keepalive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-notifyCh:
			cur := h.approvalsSnapshot(ap)
			if cur.Sig != last.Sig {
				last = cur
				send(cur)
			}
		case <-poll.C:
			cur := h.approvalsSnapshot(ap)
			if cur.Sig != last.Sig {
				last = cur
				send(cur)
			}
		case <-keepalive.C:
			fmt.Fprint(w, ": keepalive\n\n")
			flusher.Flush()
		}
	}
}

func (h *Handler) approveDecisionPost(allow bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ap := h.approvalService()
		if ap == nil {
			http.Error(w, "Approvals store is unavailable.", http.StatusServiceUnavailable)
			return
		}
		id := r.PathValue("id")
		_ = r.ParseForm()
		reason := strings.TrimSpace(r.FormValue("reason"))
		actor := "operator"
		if p, ok := auth.PrincipalFromContext(r.Context()); ok && p.Username != "" {
			actor = p.Username
		}
		if _, err := ap.Decide(id, actor, allow, reason); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		notice := "approval-denied"
		if allow {
			notice = "approval-approved"
		}
		http.Redirect(w, r, "/approvals?notice="+notice, http.StatusSeeOther)
	}
}

func (h *Handler) buildVerificationReport(scanIDStr string) (output.VerificationReport, bool, error) {
	s, ok := h.Scans.Get(scanIDStr)
	if !ok {
		return output.VerificationReport{}, false, nil
	}
	id, err := strconv.ParseInt(s.ID, 10, 64)
	if err != nil {
		return output.VerificationReport{}, false, nil
	}
	rep := output.VerificationReport{
		ScanID:      id,
		ScanName:    s.Name,
		Targets:     s.Targets,
		GeneratedAt: time.Now().UTC(),
	}
	if s.Report != nil {
		rep.Findings = s.Report.Findings
	}
	if st := h.backingStore(); st != nil {
		if atts, err := st.ListAttempts(id); err == nil {
			rep.Attempts = atts
		}
		if vs, err := st.ListVerdicts(id); err == nil {
			rep.Verdicts = vs
		}
		if rems, err := st.ListRemediations(id); err == nil {
			rep.Remediations = rems
		}
	}
	return rep, true, nil
}

func (h *Handler) verificationPage(w http.ResponseWriter, r *http.Request) {
	rep, ok, err := h.buildVerificationReport(r.PathValue("id"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if !ok {
		http.NotFound(w, r)
		return
	}
	h.render(w, r, "verification.html", page{
		Title: "Verification · " + rep.ScanName,
		Nav:   "scans",
		Crumbs: []crumb{
			{Label: "Scans", Href: "/scans"},
			{Label: rep.ScanName, Href: fmt.Sprintf("/scans/%d", rep.ScanID)},
			{Label: "Verification"},
		},
		Data: rep,
	})
}

func (h *Handler) verificationHTML(w http.ResponseWriter, r *http.Request) {
	rep, ok, err := h.buildVerificationReport(r.PathValue("id"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="nuqs-verification-%d.html"`, rep.ScanID))
	_ = output.VerificationHTML(w, rep)
}

func (h *Handler) verificationJSON(w http.ResponseWriter, r *http.Request) {
	rep, ok, err := h.buildVerificationReport(r.PathValue("id"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="nuqs-verification-%d.json"`, rep.ScanID))
	_ = output.VerificationJSON(w, rep)
}
