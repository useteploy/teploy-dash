package store

import (
	"fmt"
	"log"
	"regexp"
	"time"

	"github.com/useteploy/teploy-dash/internal/secretbox"
)

var idPattern = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// ValidID reports whether id is a safe monitor identifier: non-empty and only
// [A-Za-z0-9_-]. Monitor IDs are used directly as filenames in the file store,
// so anything else (path separators, "..", spaces) must be rejected to prevent
// path traversal / arbitrary file write. The frontend generates hex IDs, so
// this never rejects a legitimately-created monitor.
func ValidID(id string) bool {
	return idPattern.MatchString(id)
}

// CheckResult represents the result of a single uptime check.
type CheckResult struct {
	MonitorID    string        `json:"monitor_id"`
	Status       string        `json:"status"` // "up", "down", "timeout"
	StatusCode   int           `json:"status_code,omitempty"`
	ResponseTime time.Duration `json:"response_time"`
	Message      string        `json:"message,omitempty"`
	CheckedAt    time.Time     `json:"checked_at"`
	// Incarnation is the monitor incarnation the check ran under. Set by the
	// runner from the scheduler-captured configuration; SaveCheck commits
	// only when it still matches the stored monitor's incarnation (D08).
	Incarnation uint64 `json:"incarnation,omitempty"`
	// CertNotAfter is when the certificate presented on this check expires,
	// taken from the TLS handshake with the monitored host. Set on HTTPS
	// monitors, including a certificate that failed verification; nil when no
	// certificate was seen.
	CertNotAfter *time.Time `json:"cert_not_after,omitempty"`
	// CertNotBefore is the same certificate's start, which gives its lifetime: a
	// 6-day certificate is not "expiring soon" for its whole life.
	CertNotBefore *time.Time `json:"cert_not_before,omitempty"`
}

// Monitor represents an uptime monitor configuration.
type Monitor struct {
	ID       string        `json:"id"`
	Name     string        `json:"name"`
	Type     string        `json:"type"` // "http", "tcp", "ping"
	Target   string        `json:"target"`
	Interval time.Duration `json:"interval"`
	Timeout  time.Duration `json:"timeout"`
	Enabled  bool          `json:"enabled"`
	// HTTP-specific
	ExpectedStatus int    `json:"expected_status,omitempty"`
	Method         string `json:"method,omitempty"`
	// AllowInternal opts this monitor out of the default network policy that
	// rejects loopback/private/link-local/cloud-metadata targets (DASH-010).
	// Internal fleet monitoring (e.g. over Tailscale) is a real, supported use
	// case — this makes that reachability an explicit admin choice per
	// monitor rather than a default every monitor gets.
	AllowInternal bool `json:"allow_internal,omitempty"`
	// Reachable judges an HTTP check up on any status below 500: the origin
	// answered. A site's root may legitimately be a 401 or 404; what this
	// catches is a 5xx or no answer at all (a tunnel whose origin is gone).
	Reachable bool `json:"reachable,omitempty"`
	// App is set only on monitors Dash derives from the fleet: the deployed
	// app whose domain this watches. The fleet reconciler owns these and
	// never touches a monitor without it.
	App string `json:"app,omitempty"`
	// Server is the server the fleet app runs on (set by the fleet
	// reconciler; Alerts v2 suppression and the Event v2 "server" field).
	Server string `json:"server,omitempty"`
	// Alerts v2 policy (plan P3.1): consecutive failed checks before an
	// incident opens (0 = default: 3, push monitors 1), consecutive passing
	// checks before it recovers (0 = default: 2, push monitors 1), and an
	// optional reminder interval while it stays open (0 = off).
	FailAfter    int           `json:"fail_after,omitempty"`
	RecoverAfter int           `json:"recover_after,omitempty"`
	RepeatEvery  time.Duration `json:"repeat_every,omitempty"`
	// Push monitors (type "push", plan P3.8): Grace is the lateness allowed
	// past Interval before a missing ping reads as down; PushToken is the
	// secret path segment of the monitor's /api/push/<token> URL. The
	// server assigns the token; a client-supplied value is never trusted.
	Grace     time.Duration `json:"grace,omitempty"`
	PushToken string        `json:"push_token,omitempty"`
	// Incarnation is the store-assigned revision of this configuration.
	// Every SaveMonitor assigns the next number (monotonic across edits AND
	// delete+recreate, so the number is never reused — no ABA). A check
	// committed under an older incarnation is dropped by SaveCheck's CAS:
	// it describes a configuration that no longer exists (D08, A19/R34).
	// The store assigns it; a client-supplied value is never trusted.
	Incarnation uint64 `json:"incarnation,omitempty"`
}

// UptimeStats represents uptime statistics for a monitor over a period.
type UptimeStats struct {
	MonitorID     string        `json:"monitor_id"`
	TotalChecks   int           `json:"total_checks"`
	UpChecks      int           `json:"up_checks"`
	DownChecks    int           `json:"down_checks"`
	UptimePercent float64       `json:"uptime_percent"`
	AvgResponse   time.Duration `json:"avg_response"`
}

// RestoreTest is a scheduled backup verification: on its interval, dash runs
// `teploy accessory verify-backup` against the accessory's latest backup,
// which restores it into a scratch container on the server and proves it is
// usable. Only the most recent result is persisted on the entity itself —
// these run hourly/daily, so a per-run history table would be noise.
// The backup destination is NOT stored here (plan D3): the CLI resolves the
// server's backup target at run time, so dash holds no bucket, region or
// credential for a test.
type RestoreTest struct {
	Incarnation   string `json:"incarnation,omitempty"`
	ID            string `json:"id"`
	Server        string `json:"server"` // server name from servers.yml
	App           string `json:"app"`
	Accessory     string `json:"accessory"`
	IntervalHours int    `json:"interval_hours"`
	Enabled       bool   `json:"enabled"`
	// Last result
	LastRunAt      time.Time `json:"last_run_at"`
	LastOK         bool      `json:"last_ok"`
	LastDetail     string    `json:"last_detail,omitempty"`
	LastMetric     string    `json:"last_metric,omitempty"`
	LastDate       string    `json:"last_date,omitempty"` // backup timestamp that was verified
	LastDurationMs int64     `json:"last_duration_ms,omitempty"`
}

// Store is the interface for persisting monitor configs and check results.
type Store interface {
	// Monitors
	ListMonitors() ([]Monitor, error)
	GetMonitor(id string) (*Monitor, error)
	// SaveMonitor persists configuration and ASSIGNS the next incarnation on
	// m (the caller's copy is updated so schedulers capture it). The store is
	// the only incarnation authority — payload values are overwritten.
	SaveMonitor(m *Monitor) error
	DeleteMonitor(id string) error

	// Restore tests (scheduled backup verification)
	ListRestoreTests() ([]RestoreTest, error)
	GetRestoreTest(id string) (*RestoreTest, error)
	SaveRestoreTest(t RestoreTest) error
	// SaveRestoreTestResult persists ONLY the last-result fields onto the
	// stored configuration. A run completing after a config edit must not
	// overwrite the edit, and a run completing after a delete must not
	// resurrect the test (A15). A missing id is a no-op.
	//
	// F037: the first return reports whether the result was APPLIED.
	// applied=false with a nil error means the stored configuration's target
	// identity no longer matches the run's (retargeted, or deleted and
	// recreated): the result was intentionally dropped, and the caller must
	// neither alert off it nor present it as current.
	SaveRestoreTestResult(id string, result RestoreTest) (bool, error)
	DeleteRestoreTest(id string) error

	// Check results
	// SaveCheck commits a result IFF the monitor still exists and its stored
	// incarnation equals result.Incarnation (D08/A19: revision-conditional
	// check commit). applied=false with a nil error means the result was
	// intentionally dropped — the monitor was deleted, edited, or deleted and
	// recreated while the check was in flight — and the caller must neither
	// alert off it nor treat it as current. Mirrors SaveRestoreTestResult.
	SaveCheck(result CheckResult) (bool, error)
	GetChecks(monitorID string, since time.Time, limit int) ([]CheckResult, error)
	GetStats(monitorID string, since time.Time) (*UptimeStats, error)

	// Cleanup prunes check history older than RetentionDays. Implemented by
	// every backend so the retention ticker runs regardless of which is active.
	Cleanup() error

	// Lifecycle
	Close() error
}

// pushTokenPurpose binds a sealed push token to this field (secretbox AAD).
const pushTokenPurpose = "teploy-dash/store/monitor.push_token"

// sealedForWrite returns a copy of m whose PushToken is sealed for storage
// (AES-256-GCM under the data dir's master key). Both backends write this
// copy, never m itself.
func sealedForWrite(m *Monitor) (Monitor, error) {
	cp := *m
	tok, err := secretbox.Seal(pushTokenPurpose, m.PushToken)
	if err != nil {
		return Monitor{}, fmt.Errorf("sealing push token: %w", err)
	}
	cp.PushToken = tok
	return cp, nil
}

// openAfterRead decrypts a stored PushToken in place. A legacy plaintext
// token passes through (and is sealed by the next save). A token that no
// longer opens (the master key was replaced) is dropped with a log line: the
// push monitor then reads as down until an edit mints a fresh token, which
// is louder and safer than refusing to load every monitor.
func openAfterRead(m *Monitor) {
	if m.PushToken == "" {
		return
	}
	tok, err := secretbox.Open(pushTokenPurpose, m.PushToken)
	if err != nil {
		log.Printf("[store] monitor %s: push token unreadable (%v); edit the monitor to mint a new one", m.ID, err)
		tok = ""
	}
	m.PushToken = tok
}
