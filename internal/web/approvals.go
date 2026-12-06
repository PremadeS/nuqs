// Web UI handlers for human-in-the-loop MCP approvals, audit log, and
// scan verification/pen-test reports.

package web

import (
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

func (h *Handler) approvalsPage(w http.ResponseWriter, r *http.Request) {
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
	h.render(w, r, "approvals.html", page{
		Title:  "Approvals",
		Nav:    "approvals",
		Crumbs: []crumb{{Label: "Approvals"}},
		Data:   data,
	})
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
