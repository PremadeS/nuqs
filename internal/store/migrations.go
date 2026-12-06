// The database schema, as numbered migrations that run in order.

package store

import "fmt"

// migrations change the schema one step at a time. The database keeps the
// number of steps it has done in PRAGMA user_version, so Open only runs the
// new ones. Never edit a migration that's been merged, add a new one.
var migrations = []string{
	// 1: scans and what they found.
	`CREATE TABLE runs (
		id              INTEGER PRIMARY KEY,
		name            TEXT    NOT NULL,
		description     TEXT    NOT NULL DEFAULT '',
		kind            TEXT    NOT NULL,
		settings        TEXT    NOT NULL DEFAULT '{}',
		targets         TEXT    NOT NULL, -- JSON list
		status          TEXT    NOT NULL,
		error           TEXT    NOT NULL DEFAULT '',
		started         INTEGER NOT NULL, -- Unix nanoseconds, 0 when not set
		finished        INTEGER NOT NULL DEFAULT 0,
		has_report      INTEGER NOT NULL DEFAULT 0,
		report_started  INTEGER NOT NULL DEFAULT 0,
		report_finished INTEGER NOT NULL DEFAULT 0
	);
	CREATE TABLE hosts (
		run_id    INTEGER NOT NULL REFERENCES runs ON DELETE CASCADE,
		address   TEXT    NOT NULL,
		hostnames TEXT    NOT NULL -- JSON list
	);
	CREATE INDEX hosts_run ON hosts (run_id);
	CREATE TABLE services (
		run_id   INTEGER NOT NULL REFERENCES runs ON DELETE CASCADE,
		address  TEXT    NOT NULL,
		port     INTEGER NOT NULL,
		protocol TEXT    NOT NULL,
		name     TEXT    NOT NULL,
		product  TEXT    NOT NULL,
		version  TEXT    NOT NULL,
		tunnel   TEXT    NOT NULL,
		guessed  INTEGER NOT NULL
	);
	CREATE INDEX services_run ON services (run_id);
	CREATE TABLE findings (
		run_id     INTEGER NOT NULL REFERENCES runs ON DELETE CASCADE,
		finding_id TEXT    NOT NULL, -- stable across runs, see model.FindingID
		check_id   TEXT    NOT NULL,
		title      TEXT    NOT NULL,
		severity   INTEGER NOT NULL, -- model.Severity, 0 info to 4 critical
		confidence TEXT    NOT NULL,
		host       TEXT    NOT NULL,
		port       INTEGER NOT NULL,
		protocol   TEXT    NOT NULL,
		evidence   TEXT    NOT NULL,
		fix        TEXT    NOT NULL
	);
	CREATE INDEX findings_run ON findings (run_id);
	CREATE INDEX findings_finding ON findings (finding_id);
	CREATE TABLE check_errors (
		run_id   INTEGER NOT NULL REFERENCES runs ON DELETE CASCADE,
		check_id TEXT    NOT NULL,
		host     TEXT    NOT NULL,
		port     INTEGER NOT NULL,
		error    TEXT    NOT NULL
	);
	CREATE INDEX check_errors_run ON check_errors (run_id);`,

	// 2: user accounts, sessions, one-time recovery codes and scan attribution.
	`CREATE TABLE users (
		id                 TEXT    PRIMARY KEY,
		username           TEXT    NOT NULL,
		canonical_username TEXT    NOT NULL UNIQUE,
		role               TEXT    NOT NULL,
		password_hash      TEXT    NOT NULL DEFAULT '',
		created_at         INTEGER NOT NULL,
		updated_at         INTEGER NOT NULL
	);
	CREATE TABLE sessions (
		token_hash TEXT    PRIMARY KEY,
		user_id    TEXT    NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		created_at INTEGER NOT NULL,
		expires_at INTEGER NOT NULL
	);
	CREATE INDEX sessions_user ON sessions (user_id);
	CREATE TABLE one_time_codes (
		purpose    TEXT    NOT NULL,
		user_id    TEXT    NOT NULL DEFAULT '',
		code_hash  TEXT    NOT NULL,
		created_at INTEGER NOT NULL,
		expires_at INTEGER NOT NULL DEFAULT 0
	);
	CREATE INDEX codes_lookup ON one_time_codes (purpose, user_id);
	ALTER TABLE runs ADD COLUMN started_by TEXT NOT NULL DEFAULT '';`,

	// 3: what runs on each port (Nmap's CPE) and the CVE details on findings.
	`ALTER TABLE services ADD COLUMN cpe TEXT NOT NULL DEFAULT '';
	ALTER TABLE findings ADD COLUMN kev INTEGER NOT NULL DEFAULT 0;
	ALTER TABLE findings ADD COLUMN epss REAL NOT NULL DEFAULT 0;
	ALTER TABLE findings ADD COLUMN remediation TEXT NOT NULL DEFAULT '';`,

	// 4: what a logged in scan found on each host, both as JSON.
	`ALTER TABLE hosts ADD COLUMN os TEXT NOT NULL DEFAULT '';
	ALTER TABLE hosts ADD COLUMN packages TEXT NOT NULL DEFAULT '';`,

	// 5: the MAC address and vendor of hosts on the same network.
	`ALTER TABLE hosts ADD COLUMN mac TEXT NOT NULL DEFAULT '';
	ALTER TABLE hosts ADD COLUMN vendor TEXT NOT NULL DEFAULT '';`,

	// 6: the Wi-Fi networks a Wi-Fi scan checked.
	`CREATE TABLE access_points (
		run_id    INTEGER NOT NULL REFERENCES runs ON DELETE CASCADE,
		ssid      TEXT    NOT NULL,
		bssid     TEXT    NOT NULL DEFAULT '',
		channel   INTEGER NOT NULL DEFAULT 0,
		band      TEXT    NOT NULL DEFAULT '',
		signal    INTEGER NOT NULL DEFAULT 0,
		security  TEXT    NOT NULL,
		pmf       TEXT    NOT NULL,
		inferred  INTEGER NOT NULL DEFAULT 0,
		connected INTEGER NOT NULL DEFAULT 0
	);
	CREATE INDEX access_points_run ON access_points (run_id);`,

	// 7: MCP safety approvals, append-only audit log, verification attempts,
	// verdicts, finding exploitability, and defensive remediation plans.
	`ALTER TABLE findings ADD COLUMN exploitability TEXT NOT NULL DEFAULT '';
	ALTER TABLE findings ADD COLUMN exploitability_reason TEXT NOT NULL DEFAULT '';

	CREATE TABLE approvals (
		id              TEXT    PRIMARY KEY,
		scan_id         INTEGER NOT NULL DEFAULT 0,
		finding_id      TEXT    NOT NULL DEFAULT '',
		plan_id         TEXT    NOT NULL DEFAULT '',
		action          TEXT    NOT NULL,
		target          TEXT    NOT NULL DEFAULT '',
		args            TEXT    NOT NULL DEFAULT '{}',
		declared_tier   TEXT    NOT NULL,
		classified_tier TEXT    NOT NULL,
		effective_tier  TEXT    NOT NULL,
		reversibility   TEXT    NOT NULL DEFAULT '',
		status          TEXT    NOT NULL,
		requested_by    TEXT    NOT NULL DEFAULT '',
		decided_by      TEXT    NOT NULL DEFAULT '',
		reason          TEXT    NOT NULL DEFAULT '',
		created_at      INTEGER NOT NULL,
		decided_at      INTEGER NOT NULL DEFAULT 0
	);
	CREATE INDEX approvals_status ON approvals (status, created_at DESC);
	CREATE INDEX approvals_scan ON approvals (scan_id);

	CREATE TABLE audit_log (
		id             INTEGER PRIMARY KEY AUTOINCREMENT,
		timestamp      INTEGER NOT NULL,
		actor          TEXT    NOT NULL,
		tool           TEXT    NOT NULL,
		target         TEXT    NOT NULL DEFAULT '',
		args           TEXT    NOT NULL DEFAULT '',
		declared_tier  TEXT    NOT NULL DEFAULT '',
		effective_tier TEXT    NOT NULL,
		approval_id    TEXT    NOT NULL DEFAULT '',
		scope_ok       INTEGER NOT NULL DEFAULT 0,
		outcome        TEXT    NOT NULL,
		detail         TEXT    NOT NULL DEFAULT ''
	);
	CREATE INDEX audit_log_time ON audit_log (timestamp DESC);
	CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log
	BEGIN
		SELECT RAISE(ABORT, 'audit_log is append-only');
	END;
	CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log
	BEGIN
		SELECT RAISE(ABORT, 'audit_log is append-only');
	END;

	CREATE TABLE attempts (
		id          TEXT    PRIMARY KEY,
		scan_id     INTEGER NOT NULL REFERENCES runs ON DELETE CASCADE,
		finding_id  TEXT    NOT NULL DEFAULT '',
		plan_id     TEXT    NOT NULL DEFAULT '',
		kind        TEXT    NOT NULL,
		technique   TEXT    NOT NULL DEFAULT '',
		target      TEXT    NOT NULL DEFAULT '',
		status      TEXT    NOT NULL,
		summary     TEXT    NOT NULL DEFAULT '',
		approval_id TEXT    NOT NULL DEFAULT '',
		created_at  INTEGER NOT NULL,
		finished_at INTEGER NOT NULL DEFAULT 0
	);
	CREATE INDEX attempts_scan ON attempts (scan_id, created_at DESC);
	CREATE INDEX attempts_finding ON attempts (finding_id);

	CREATE TABLE attempt_steps (
		id            INTEGER PRIMARY KEY AUTOINCREMENT,
		attempt_id    TEXT    NOT NULL REFERENCES attempts(id) ON DELETE CASCADE,
		seq           INTEGER NOT NULL,
		action        TEXT    NOT NULL,
		target        TEXT    NOT NULL DEFAULT '',
		tier          TEXT    NOT NULL,
		payload       TEXT    NOT NULL DEFAULT '',
		response      TEXT    NOT NULL DEFAULT '',
		outcome       TEXT    NOT NULL,
		confidence    TEXT    NOT NULL DEFAULT '',
		approval_id   TEXT    NOT NULL DEFAULT '',
		evidence_json TEXT    NOT NULL DEFAULT '[]',
		started_at    INTEGER NOT NULL,
		finished_at   INTEGER NOT NULL DEFAULT 0
	);
	CREATE INDEX attempt_steps_attempt ON attempt_steps (attempt_id, seq);

	CREATE TABLE verdicts (
		id                INTEGER PRIMARY KEY AUTOINCREMENT,
		scan_id           INTEGER NOT NULL REFERENCES runs ON DELETE CASCADE,
		finding_id        TEXT    NOT NULL,
		attempt_id        TEXT    NOT NULL DEFAULT '',
		verdict           TEXT    NOT NULL,
		reason            TEXT    NOT NULL,
		confidence        TEXT    NOT NULL,
		original_severity INTEGER NOT NULL,
		adjusted_severity INTEGER NOT NULL,
		evidence_summary  TEXT    NOT NULL DEFAULT '',
		recorded_at       INTEGER NOT NULL
	);
	CREATE INDEX verdicts_scan ON verdicts (scan_id, recorded_at DESC);
	CREATE INDEX verdicts_finding ON verdicts (scan_id, finding_id);

	CREATE TABLE remediations (
		id             TEXT    PRIMARY KEY,
		scan_id        INTEGER NOT NULL REFERENCES runs ON DELETE CASCADE,
		finding_id     TEXT    NOT NULL DEFAULT '',
		fix_group      TEXT    NOT NULL DEFAULT '',
		title          TEXT    NOT NULL,
		target         TEXT    NOT NULL DEFAULT '',
		actions_json   TEXT    NOT NULL DEFAULT '[]',
		rollback_notes TEXT    NOT NULL DEFAULT '',
		status         TEXT    NOT NULL,
		approval_id    TEXT    NOT NULL DEFAULT '',
		verified       INTEGER NOT NULL DEFAULT 0,
		verify_detail  TEXT    NOT NULL DEFAULT '',
		created_at     INTEGER NOT NULL,
		updated_at     INTEGER NOT NULL
	);
	CREATE INDEX remediations_scan ON remediations (scan_id, created_at DESC);`,
}

// migrate runs the migrations this database hasn't had yet, each in its own
// transaction, so a failed one leaves the database as it was. The version is
// read inside the transaction, which holds the write lock from its start
// (_txlock=immediate in Open), so when several Nuqs processes open a new
// database at once, one migrates and the others wait and then see it's done.
func (s *Store) migrate() error {
	for {
		done, err := s.migrateOne()
		if err != nil || done {
			return err
		}
	}
}

// migrateOne runs the next migration, or reports that there's none left.
func (s *Store) migrateOne() (bool, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return false, fmt.Errorf("read schema version: %w", err)
	}
	defer func() { _ = tx.Rollback() }() // does nothing after Commit
	var version int
	if err := tx.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		return false, fmt.Errorf("read schema version: %w", err)
	}
	if version > len(migrations) {
		return false, fmt.Errorf("the database is from a newer Nuqs (schema %d, this one knows %d), update Nuqs", version, len(migrations))
	}
	if version == len(migrations) {
		return true, nil
	}
	if _, err := tx.Exec(migrations[version]); err != nil {
		return false, fmt.Errorf("schema step %d: %w", version+1, err)
	}
	// PRAGMA can't take a ? parameter, the number is our own.
	if _, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, version+1)); err != nil {
		return false, fmt.Errorf("schema step %d: %w", version+1, err)
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("schema step %d: %w", version+1, err)
	}
	return false, nil
}
