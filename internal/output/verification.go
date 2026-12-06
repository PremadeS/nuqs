// Verification and pen-test report exports built from attempts, evidence,
// verdicts, and defensive remediation plans (HTML/PDF-printable, JSON, text).

package output

import (
	"encoding/json"
	"html/template"
	"io"
	"strings"
	"time"

	"github.com/nuqs-org/nuqs/internal/model"
)

// VerificationReport bundles a scan's findings, verification attempts with
// step-by-step evidence, exploitability verdicts, and remediation plans.
type VerificationReport struct {
	ScanID       int64                   `json:"scan_id"`
	ScanName     string                  `json:"scan_name"`
	Targets      []string                `json:"targets"`
	GeneratedAt  time.Time               `json:"generated_at"`
	Findings     []model.Finding         `json:"findings"`
	Attempts     []model.Attempt         `json:"attempts"`
	Verdicts     []model.Verdict         `json:"verdicts"`
	Remediations []model.RemediationPlan `json:"remediations,omitempty"`
}

// VerdictCounts returns counts of findings by exploitability verdict.
func (r VerificationReport) VerdictCounts() map[model.VerdictKind]int {
	counts := map[model.VerdictKind]int{}
	for _, f := range r.Findings {
		if f.Exploitability != "" {
			counts[f.Exploitability]++
		}
	}
	return counts
}

var verificationHTML = template.Must(template.New("verification").Funcs(template.FuncMap{
	"join": strings.Join,
	"clock": func(t time.Time) string {
		if t.IsZero() {
			return "—"
		}
		return t.UTC().Format("2006-01-02 15:04:05 UTC")
	},
}).Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Nuqs verification report · {{.ScanName}}</title><style>
:root{color-scheme:light;font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;color:#1d1d1f;background:#f5f5f7}
body{max-width:1040px;margin:0 auto;padding:40px 24px 64px}
header{border-bottom:2px solid #111;padding-bottom:16px;margin-bottom:24px}
h1{font-size:28px;margin:0 0 4px}h2{font-size:18px;margin:28px 0 10px}h3{font-size:15px;margin:0 0 6px}
.muted{color:#666}
.summary{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:20px}
.card,.summary div{background:#fff;border:1px solid #ddd;border-radius:10px;padding:14px}
.summary strong{display:block;font-size:24px}
.card{margin:10px 0}
.pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:12px;font-weight:600;text-transform:uppercase;background:#eee}
.pill.confirmed{background:#fee4e2;color:#b42318}.pill.blocked{background:#e0f2fe;color:#026aa2}
.pill.exposed{background:#fef0c7;color:#93370d}.pill.false_positive{background:#ecfdf3;color:#027a48}
.pill.inconclusive{background:#f2f4f7;color:#475467}
table{width:100%;border-collapse:collapse;background:#fff;margin-top:8px}
th,td{text-align:left;vertical-align:top;padding:8px 10px;border-bottom:1px solid #e5e5e7}
th{background:#f2f2f5}
pre,code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.5px}
pre{background:#f7f7f9;border:1px solid #e5e5e7;border-radius:6px;padding:8px;white-space:pre-wrap;overflow-wrap:anywhere}
@media print{body{padding:0}.card,.summary div{break-inside:avoid}}
</style></head><body>
<header>
<h1>Nuqs verification &amp; pen-test report</h1>
<p class="muted">Scan #{{.ScanID}} · {{.ScanName}} · Targets: {{join .Targets ", "}}</p>
<p class="muted">Generated {{clock .GeneratedAt}}</p>
</header>
<main>
<section class="summary">
  <div><strong>{{len .Findings}}</strong>findings</div>
  <div><strong>{{len .Verdicts}}</strong>verdicts recorded</div>
  <div><strong>{{len .Attempts}}</strong>verification attempts</div>
  <div><strong>{{len .Remediations}}</strong>remediation plans</div>
</section>

<h2>Exploitability verdicts</h2>
{{if .Verdicts}}
<table><thead><tr><th>Finding</th><th>Verdict</th><th>Severity</th><th>Confidence</th><th>Reason &amp; evidence</th></tr></thead><tbody>
{{range .Verdicts}}<tr>
  <td><code>{{.FindingID}}</code></td>
  <td><span class="pill {{.Verdict}}">{{.Verdict.Label}}</span></td>
  <td>{{.OriginalSeverity}} &rarr; <strong>{{.AdjustedSeverity}}</strong></td>
  <td>{{.Confidence}}</td>
  <td>{{.Reason}}{{if .EvidenceSummary}}<pre>{{.EvidenceSummary}}</pre>{{end}}</td>
</tr>{{end}}
</tbody></table>
{{else}}<p class="card muted">No verification verdicts recorded for this scan yet.</p>{{end}}

<h2>Attempts &amp; evidence trail</h2>
{{if .Attempts}}{{range .Attempts}}
<article class="card">
  <h3><code>{{.ID}}</code> · {{.Kind}} · {{.Technique}} · <span class="pill">{{.Status}}</span></h3>
  <p class="muted">Target: <code>{{.Target}}</code>{{if .ApprovalID}} · Approval: <code>{{.ApprovalID}}</code>{{end}} · {{clock .CreatedAt}}</p>
  {{if .Summary}}<p>{{.Summary}}</p>{{end}}
  {{if .Steps}}
  <table><thead><tr><th>#</th><th>Action</th><th>Tier</th><th>Outcome</th><th>Payload / Response</th></tr></thead><tbody>
  {{range .Steps}}<tr>
    <td>{{.Seq}}</td>
    <td><code>{{.Action}}</code></td>
    <td><code>{{.Tier}}</code></td>
    <td>{{.Outcome}}</td>
    <td>{{if .Payload}}<div><strong>Payload:</strong> <code>{{.Payload}}</code></div>{{end}}{{if .Response}}<pre>{{.Response}}</pre>{{end}}</td>
  </tr>{{end}}
  </tbody></table>
  {{end}}
</article>
{{end}}{{else}}<p class="card muted">No verification attempts recorded yet.</p>{{end}}

{{if .Remediations}}
<h2>Defensive remediation &amp; verification</h2>
{{range .Remediations}}
<article class="card">
  <h3>{{.Title}} · <span class="pill">{{.Status}}</span>{{if .Verified}} <span class="pill false_positive">verified fixed</span>{{end}}</h3>
  <p class="muted">Plan <code>{{.ID}}</code> · Target <code>{{.Target}}</code>{{if .ApprovalID}} · Approval <code>{{.ApprovalID}}</code>{{end}}</p>
  {{if .VerifyDetail}}<p><strong>Verify-after:</strong> {{.VerifyDetail}}</p>{{end}}
  {{if .Actions}}<ul>{{range .Actions}}<li><strong>[{{.Kind}}]</strong> {{.Description}}{{if .Command}} (<code>{{.Command}}</code>){{end}}</li>{{end}}</ul>{{end}}
  <p><strong>Rollback notes:</strong> {{.RollbackNotes}}</p>
</article>
{{end}}
{{end}}
</main></body></html>`))

// VerificationHTML writes a self-contained, printable (PDF-ready) pen-test and
// verification report built from attempts, evidence, verdicts, and remediations.
func VerificationHTML(w io.Writer, rep VerificationReport) error {
	if rep.GeneratedAt.IsZero() {
		rep.GeneratedAt = time.Now().UTC()
	}
	return verificationHTML.Execute(w, rep)
}

// VerificationJSON writes the verification report as indented JSON.
func VerificationJSON(w io.Writer, rep VerificationReport) error {
	if rep.GeneratedAt.IsZero() {
		rep.GeneratedAt = time.Now().UTC()
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}

// VerificationText writes a concise terminal summary of verification verdicts
// and attempts.
func VerificationText(w io.Writer, rep VerificationReport) error {
	p := &printer{w: w}
	p.f("Verification report for scan %d (%s)\n", rep.ScanID, rep.ScanName)
	p.f("Targets: %s\n", strings.Join(rep.Targets, ", "))
	p.f("Summary: %d findings, %d verdicts, %d attempts, %d remediation plans\n",
		len(rep.Findings), len(rep.Verdicts), len(rep.Attempts), len(rep.Remediations))
	if len(rep.Verdicts) > 0 {
		p.f("\nVerdicts:\n")
		for _, v := range rep.Verdicts {
			p.f("  [%s] %s (%s -> %s): %s\n", strings.ToUpper(v.Verdict.Label()), v.FindingID, v.OriginalSeverity, v.AdjustedSeverity, v.Reason)
		}
	}
	if len(rep.Remediations) > 0 {
		p.f("\nRemediations:\n")
		for _, r := range rep.Remediations {
			p.f("  [%s] %s (verified=%v): %s\n", r.Status, r.Title, r.Verified, r.VerifyDetail)
		}
	}
	return p.err
}
