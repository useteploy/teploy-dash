package server

// csp_test.go — audit D-4 (2026-12): the CSP restricts scripts, and every
// inline script the binary ships is admitted by hash so the UI keeps
// working.

import (
	"crypto/sha256"
	"encoding/base64"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
)

func shippedFrontend(t *testing.T) fs.FS {
	t.Helper()
	dir := "../../cmd/teploy-dash/frontend"
	if _, err := os.Stat(dir + "/index.html"); err != nil {
		t.Fatalf("frontend not found at %s: %v", dir, err)
	}
	return os.DirFS(dir)
}

func cspDirectives(t *testing.T, header string) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	for _, d := range strings.Split(header, ";") {
		fields := strings.Fields(d)
		if len(fields) == 0 {
			continue
		}
		out[fields[0]] = fields[1:]
	}
	return out
}

func servedCSP(t *testing.T, s *Server, path string) string {
	t.Helper()
	rec := httptest.NewRecorder()
	s.handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	csp := rec.Header().Get("Content-Security-Policy")
	if csp == "" {
		t.Fatalf("%s: no Content-Security-Policy", path)
	}
	return csp
}

func TestCSPRestrictsScripts(t *testing.T) {
	s := New(Config{DataDir: t.TempDir(), NoAuth: true, Frontend: shippedFrontend(t), PublicStatus: true})
	for _, p := range []string{"/", "/login", "/status", "/api/health"} {
		d := cspDirectives(t, servedCSP(t, s, p))
		script, ok := d["script-src"]
		if !ok {
			t.Fatalf("%s: CSP has no script-src", p)
		}
		for _, src := range script {
			switch {
			case src == "'self'", src == "'unsafe-eval'", strings.HasPrefix(src, "'sha256-"):
			default:
				// 'unsafe-inline', a scheme, a host or '*' would re-admit
				// javascript: URLs or injected script.
				t.Fatalf("%s: script-src admits %s", p, src)
			}
		}
		if got := strings.Join(d["script-src-attr"], " "); got != "'none'" {
			t.Fatalf("%s: script-src-attr = %q, want 'none'", p, got)
		}
		if got := strings.Join(d["object-src"], " "); got != "'none'" {
			t.Fatalf("%s: object-src = %q", p, got)
		}
		if got := strings.Join(d["frame-ancestors"], " "); got != "'none'" {
			t.Fatalf("%s: frame-ancestors = %q", p, got)
		}
		if got := strings.Join(d["base-uri"], " "); got != "'self'" {
			t.Fatalf("%s: base-uri = %q", p, got)
		}
	}
}

// Every inline <script> in the shipped pages (and the status page) must be
// admitted by hash, or the page breaks under the policy.
func TestCSPAdmitsEveryShippedInlineScript(t *testing.T) {
	front := shippedFrontend(t)
	s := New(Config{DataDir: t.TempDir(), NoAuth: true, Frontend: front, PublicStatus: true})
	script := " " + strings.Join(cspDirectives(t, servedCSP(t, s, "/"))["script-src"], " ") + " "
	docs := map[string]string{"status page": statusPageHTML}
	for _, name := range []string{"index.html", "login.html", "setup.html"} {
		raw, err := fs.ReadFile(front, name)
		if err != nil {
			t.Fatal(err)
		}
		docs[name] = string(raw)
	}
	anyScript := regexp.MustCompile(`(?is)<script([^>]*)>(.*?)</script>`)
	inline := 0
	for name, doc := range docs {
		for _, m := range anyScript.FindAllStringSubmatch(doc, -1) {
			attrs, body := strings.TrimSpace(m[1]), m[2]
			if strings.Contains(attrs, "src=") {
				if strings.TrimSpace(body) != "" {
					t.Fatalf("%s: a src script also carries a body", name)
				}
				continue
			}
			if attrs != "" {
				t.Fatalf("%s: inline <script %s> is not hashed (only bare <script> blocks are); drop the attributes or move it to /js", name, attrs)
			}
			sum := sha256.Sum256([]byte(body))
			want := "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
			if !strings.Contains(script, " "+want+" ") {
				t.Fatalf("%s: inline script %s… is not in script-src", name, strings.TrimSpace(body)[:min(40, len(strings.TrimSpace(body)))])
			}
			inline++
		}
	}
	if inline < 4 {
		t.Fatalf("found %d inline scripts, expected the theme, login, setup and status scripts", inline)
	}
}

// Inline event-handler attributes and javascript: URLs would be blocked by
// the policy; none may ship.
func TestShippedPagesUseNoInlineHandlersOrJavascriptURLs(t *testing.T) {
	front := shippedFrontend(t)
	handler := regexp.MustCompile(`(?i)<[^>]*\son[a-z]+\s*=`)
	jsURL := regexp.MustCompile(`(?i)(href|src|action)\s*=\s*["']\s*javascript:`)
	for _, name := range []string{"index.html", "login.html", "setup.html"} {
		raw, err := fs.ReadFile(front, name)
		if err != nil {
			t.Fatal(err)
		}
		if m := handler.Find(raw); m != nil {
			t.Fatalf("%s: inline event handler %q", name, m)
		}
		if m := jsURL.Find(raw); m != nil {
			t.Fatalf("%s: javascript: URL %q", name, m)
		}
	}
}
