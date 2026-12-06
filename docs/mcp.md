<!-- Guide to running Nuqs as an MCP server with offensive verification, defensive remediation, and human-in-the-loop safety gates. -->

# MCP Server & Agent Verification

Nuqs exposes a model-agnostic [Model Context Protocol (MCP)](https://modelcontextprotocol.io) server so external LLM agents—both an offensive **verifier (red-teamer)** and a defensive **remediator**—can drive Nuqs while Go enforces every safety control.

> **Core safety invariant:** *The model decides what to do; Go decides whether it is allowed.*
> Scope, action tier classification, human approval, and append-only auditing all live in Go (`internal/approve`) and cannot be weakened by any tool argument or prompt.

---

## Quick Start

### Stdio transport (local MCP clients)

```bash
# Safe default: read tools + non-destructive built-in check verification.
# Destructive steps and remediation apply are refused.
nuqs mcp

# Strictly read-only (zero network probes):
nuqs mcp --read-only

# Enable human-gated destructive/RF verification and remediation apply:
nuqs mcp --allow-destructive --allow-apply
```

### HTTP+SSE & Streamable HTTP transport (remote / Azure demo)

```bash
nuqs mcp --http 127.0.0.1:9003
```

Endpoints exposed:
- `GET /sse` + `POST /message?session=<id>` — classic MCP HTTP+SSE transport
- `POST /mcp` — Streamable HTTP JSON-RPC 2.0 endpoint
- `GET /health` — server health and active tool count

---

## Action Tiers & Safety Controls

Go classifies every action independently of what the agent declares (`approve.Classify`). The stricter tier always wins, and unknown actions fail closed to `destructive`.

| Tier | Examples | Approval Required | Policy Flag |
|---|---|---|---|
| `read` | `read.*`, `redteam.list_techniques`, `redteam.get_report`, `remediate.propose_plan` | Never | Always allowed |
| `active_non_destructive` | `redteam.verify_finding`, `redteam.submit_plan`, `redteam.record_verdict`, `remediate.verify_fix` | Optional (`--require-active-approval`) | Disabled in `--read-only` |
| `destructive` | `redteam.run_step`, `remediate.apply_plan`, unknown tools | **Always** (single-use human approval) | `--allow-destructive` (or `--allow-apply` for remediation) |
| `sustained_rf` | `redteam.start_rf_check` | **Always** (single-use human approval) | `--allow-destructive`, Linux only, BSSID in saved Wi-Fi scan, PMF ≠ `required` |

### Human-in-the-Loop Approvals & Append-Only Audit Log

When a gated tool is called without an approved token, Nuqs creates a `pending` approval in SQLite and returns `{pending: true, approval: {id: "apr-..."}}`. The agent polls `read.get_approval` while a human reviews and decides via:

- **Web UI:** Open `/approvals` in `nuqs serve` to inspect the scan/finding context, model-declared vs Go-classified tier, reversibility, and click **Approve** or **Deny**.
- **CLI fallback:**
  ```bash
  nuqs approvals list
  nuqs approvals approve <id> --reason "Verified in lab"
  nuqs approvals deny <id> --reason "Out of maintenance window"
  nuqs approvals audit -n 50
  ```

Approvals are **single-use** (`pending` → `approved` → `executed`) and bound to the exact action, scan ID, and target. Every MCP call, scope check, refusal, approval decision, and execution outcome is written to the `audit_log` table, protected by SQLite `BEFORE UPDATE` and `BEFORE DELETE` triggers so entries cannot be modified or deleted.

---

## Tool Namespaces

### `read.*` (Zero side effects)
- `read.list_scans`, `read.get_scan`
- `read.list_hosts`, `read.get_host`
- `read.list_findings`, `read.get_finding`
- `read.list_wifi_aps` — saved Wi-Fi access points with PMF status and deauth verdict
- `read.get_approval`, `read.list_audit`

### `redteam.*` (Offensive verifier)
- `redteam.list_techniques` — built-in non-destructive Nuqs checks exposed as verification tools
- `redteam.submit_plan` — plan-first submission with Go scope & tier checks across all steps
- `redteam.verify_finding` — runs a real built-in Nuqs check against an in-scope finding, records evidence, and updates the finding's exploitability verdict, confidence, and severity
- `redteam.record_verdict` — records `confirmed`, `blocked`, `exposed`, `false_positive`, or `inconclusive` with reasoning
- `redteam.run_step` — plan-first, human-gated higher-tier step (ships with a safe dry-run executor by default)
- `redteam.start_rf_check` / `redteam.stop_rf_check` — bounded, Linux-only, BSSID-scoped RF lifecycle controls that refuse `PMF=required` APs and support immediate stop (ships with a safe dry-run executor by default)
- `redteam.get_report` — full verification & pen-test report (attempts, evidence, verdicts, remediations)

### `remediate.*` (Defensive mirror)
- `remediate.propose_plan` — proposes structured remediation actions (`patch`, `config`, `firewall`, `disable_service`) and rollback notes for a finding or By-fix group
- `remediate.apply_plan` — human-gated apply step (ships with a safe dry-run applier by default)
- `remediate.verify_fix` — re-runs the relevant Nuqs built-in check(s) to confirm the vulnerability is fixed
- `remediate.list_plans` — lists remediation plans and verification outcomes for a scan

---

## Reports & Diff Integration

- **Web UI:** Open any completed scan and click **Verification** (`/scans/{id}/report/verification`) or export **Verification HTML** (printable to PDF) and **Verification JSON**.
- **Diff:** `nuqs diff` surfaces exploitability verdicts (`[confirmed]`, `[blocked]`, etc.) and tracks `prev_exploitability` changes across scans.
