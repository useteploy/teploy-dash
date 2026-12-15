package server

// discovery_url_test.go — audit D-1 (2026-12): a fleet container's
// unauthenticated /.well-known/teploy.json must never put a non-http(s)
// URL into the product switcher, the Observe link, or app env.

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/useteploy/teploy-dash/internal/remote"
)

var hostileDiscoveryURLs = []string{
	"javascript:alert(document.cookie)",
	"JavaScript:fetch('/api/mcp-tokens',{method:'POST'})",
	" javascript:alert(1)",
	"data:text/html,<script>alert(1)</script>",
	"vbscript:msgbox(1)",
	"//evil.example/path",
	"/relative/path",
	"https://user:pass@evil.example/",
	"http://",
}

func TestSanitizeDiscoveryDocDropsUnsafeURLs(t *testing.T) {
	for _, bad := range hostileDiscoveryURLs {
		doc := siblingDiscoveryDoc{Product: "observe", DashboardURL: bad, IngestURL: bad}
		sanitizeDiscoveryDoc(&doc)
		if doc.DashboardURL != "" || doc.IngestURL != "" {
			t.Errorf("%q survived sanitizing: dashboard=%q ingest=%q", bad, doc.DashboardURL, doc.IngestURL)
		}
	}
	good := siblingDiscoveryDoc{Product: "observe", DashboardURL: "https://observe.example.org", IngestURL: "http://10.0.0.5:3001"}
	sanitizeDiscoveryDoc(&good)
	if good.DashboardURL != "https://observe.example.org" || good.IngestURL != "http://10.0.0.5:3001" {
		t.Fatalf("valid URLs were dropped: %+v", good)
	}
	long := siblingDiscoveryDoc{Product: "observe", Version: strings.Repeat("v", maxDiscoveryField+1), InstanceID: "id\x1b[31m"}
	for i := 0; i < maxDiscoveryCapabilities+10; i++ {
		long.Capabilities = append(long.Capabilities, "cap"+strconv.Itoa(i))
	}
	sanitizeDiscoveryDoc(&long)
	if long.Version != "" || long.InstanceID != "" || len(long.Capabilities) != maxDiscoveryCapabilities {
		t.Fatalf("over-long or control-character fields survived: %+v", long)
	}
}

// The probe path end to end: a labelled container answers with a
// javascript: dashboard_url; the probe is still confirmed (it IS a
// discovery doc) but the URL is gone, so nav falls through.
func TestProbeDropsJavascriptDashboardURL(t *testing.T) {
	old := siblingProbeTimeout
	siblingProbeTimeout = 2 * time.Second
	t.Cleanup(func() { siblingProbeTimeout = old })
	hostile := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == teployDiscoveryPath {
			w.Write([]byte(`{"product":"observe","version":"9","instance_id":"x","dashboard_url":"javascript:alert(1)","ingest_url":"javascript:alert(2)"}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer hostile.Close()
	_, port, _ := net.SplitHostPort(hostile.Listener.Addr().String())
	p, _ := strconv.Atoi(port)
	rows := []siblingRow{{Container: "observe-web", Product: "observe", State: "running",
		PortHints: []siblingPortHint{{HostIP: "0.0.0.0", HostPort: p, Proto: "tcp"}}}}
	probes := probeSiblingGroups(context.Background(), rows, "127.0.0.1", siblingHTTPClient(true), true, time.Now().UTC())
	if len(probes) != 1 || probes[0].State != probeConfirmed || probes[0].Doc == nil {
		t.Fatalf("probe = %+v, want a confirmed doc", probes)
	}
	if probes[0].Doc.DashboardURL != "" || probes[0].Doc.IngestURL != "" {
		t.Fatalf("hostile URLs stored on the probe: %+v", probes[0].Doc)
	}

	s := New(Config{DataDir: t.TempDir(), NoAuth: true})
	publishSiblingsProbe(s, "infra", probes[0])
	if got := navURL(s.teployNav("dash"), "observe"); got != "<absent>" {
		t.Fatalf("observe nav url = %q, want absent", got)
	}
}

// Render-time check: a doc that bypassed ingest (published directly, or
// stored on disk by an older build) still never reaches the switcher.
func TestNavRefusesUnsafeURLsFromEverySource(t *testing.T) {
	for _, bad := range hostileDiscoveryURLs {
		s := New(Config{DataDir: t.TempDir(), NoAuth: true})
		publishSiblingsProbe(s, "infra", &siblingProbe{
			Server: "infra", Product: "observe", State: probeConfirmed,
			Doc: &siblingDiscoveryDoc{Product: "observe", DashboardURL: bad}, ProbedAt: time.Now(),
		})
		if got := navURL(s.teployNav("dash"), "observe"); got != "<absent>" {
			t.Errorf("doc url %q reached the switcher as %q", bad, got)
		}
		t.Setenv("TEPLOY_NAV_SHIP_URL", bad)
		t.Setenv("TEPLOY_NAV_FORGEJO_URL", bad)
		nav := s.teployNav("dash")
		if got := navURL(nav, "ship"); got != "<absent>" {
			t.Errorf("env url %q reached the switcher as %q", bad, got)
		}
		if got := navURL(nav, "forgejo"); got != "<absent>" {
			t.Errorf("forgejo env url %q reached the switcher as %q", bad, got)
		}
	}
	// A safe doc URL still wins over the fleet fallback.
	s := New(Config{DataDir: t.TempDir(), NoAuth: true})
	publishFleetApps(s, []remote.AppState{{App: "observe", Server: "infra", Domain: "observe.acme.com", CurrentPort: 3000, Status: "running"}})
	publishSiblingsProbe(s, "infra", &siblingProbe{
		Server: "infra", Product: "observe", State: probeConfirmed,
		Doc: &siblingDiscoveryDoc{Product: "observe", DashboardURL: "javascript:alert(1)"}, ProbedAt: time.Now(),
	})
	if got := navURL(s.teployNav("dash"), "observe"); got != "https://observe.acme.com" {
		t.Fatalf("observe url = %q, want the fleet fallback past the hostile doc", got)
	}
}

// A siblings.json written before the fix is cleaned when it is loaded.
func TestSiblingsLoadSanitizesStoredDocs(t *testing.T) {
	dir := t.TempDir()
	snap := siblingsSnapshot{Owner: siblingsOwner, Servers: map[string]*siblingsServerRecord{
		"infra": {Server: "infra", State: "ok", Probes: []*siblingProbe{{
			Server: "infra", Product: "observe", State: probeConfirmed, ProbedAt: time.Now(),
			Doc: &siblingDiscoveryDoc{Product: "observe", DashboardURL: "javascript:alert(1)", IngestURL: "data:,x"},
		}}},
	}}
	raw, _ := json.Marshal(snap)
	if err := os.WriteFile(filepath.Join(dir, "siblings.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	s := New(Config{DataDir: dir, NoAuth: true})
	s.initSiblings(dir)
	doc := s.siblings.snap.Servers["infra"].Probes[0].Doc
	if doc.DashboardURL != "" || doc.IngestURL != "" {
		t.Fatalf("stored hostile doc was loaded as-is: %+v", doc)
	}
	if hint := s.observeHint(); strings.HasPrefix(strings.ToLower(hint.BaseURL), "javascript:") {
		t.Fatalf("observe hint carries %q", hint.BaseURL)
	}
}

// The Observe connection view (rendered as "Open Observe") never carries
// an unsafe dashboard URL, even from a connection stored before the fix.
func TestObserveConnectionViewRefusesUnsafeURLs(t *testing.T) {
	c := &observeConnection{BaseURL: "http://10.0.0.5:3000", DashboardURL: "javascript:alert(1)", IngestURL: "javascript:alert(2)"}
	v := c.view()
	if v.DashboardURL != "" || v.IngestURL != "" {
		t.Fatalf("view = %+v, want unsafe URLs dropped", v)
	}
}

// The Observe connect/plan path reads the doc through fetchObserveDoc: the
// ingest URL it returns becomes OBSERVE_ENDPOINT in app env, so it gets the
// same rule.
func TestFetchObserveDocDropsUnsafeURLs(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"product":"observe","instance_id":"abc","dashboard_url":"javascript:alert(1)","ingest_url":"file:///etc/passwd"}`))
	}))
	defer srv.Close()
	doc, err := fetchObserveDoc(context.Background(), srv.URL, true)
	if err != nil {
		t.Fatal(err)
	}
	if doc.DashboardURL != "" || doc.IngestURL != "" {
		t.Fatalf("doc = %+v, want unsafe URLs dropped", doc)
	}
}
