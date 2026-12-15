package server

import (
	"crypto/sha256"
	"encoding/base64"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"
)

// Content-Security-Policy (audit D-4, 2026-12).
//
// The baseline used to carry no script-src, so a javascript: URL that
// reached an href (D-1) or any injected inline script ran unrestricted.
// The policy now allows scripts only from this origin plus the exact inline
// <script> blocks the binary ships, identified by hash:
//
//   - 'self' covers /js/*.js (Alpine, app.js, operations.js, age).
//   - 'unsafe-eval' stays because the standard Alpine build compiles its
//     x-* expressions with the Function constructor. Moving to Alpine's CSP
//     build means rewriting every inline expression in index.html, which is
//     tracked separately (AUDIT_OPEN A10). 'unsafe-eval' does not re-enable
//     inline <script>, inline event-handler attributes or javascript: URLs:
//     those all need 'unsafe-inline', which this policy never grants.
//   - The inline blocks (index.html's pre-paint theme switch, the login and
//     setup page scripts, the public status page) are hashed from the
//     embedded files at startup, so editing one cannot silently break it.
//
// Styles keep 'unsafe-inline' (the pages use style attributes throughout;
// CSS cannot run script). Images may come from any http(s) origin because
// shortcut favicons are fetched from the shortcut's own site.

// inlineScriptRE matches bare inline <script> blocks. A tag with attributes
// (src, defer, type) is external or not JavaScript, and is not hashed.
var inlineScriptRE = regexp.MustCompile(`(?is)<script>(.*?)</script>`)

// inlineScriptHashes returns the CSP source expressions ('sha256-…') for
// every inline script block in the given documents, de-duplicated and
// sorted so the header is stable.
func inlineScriptHashes(docs ...[]byte) []string {
	seen := map[string]bool{}
	for _, doc := range docs {
		for _, m := range inlineScriptRE.FindAllSubmatch(doc, -1) {
			sum := sha256.Sum256(m[1])
			seen["'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'"] = true
		}
	}
	out := make([]string, 0, len(seen))
	for h := range seen {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// frontendInlineScriptHashes hashes the inline scripts of every top-level
// HTML page in the embedded frontend plus the public status page.
func frontendInlineScriptHashes(frontend fs.FS) []string {
	docs := [][]byte{[]byte(statusPageHTML)}
	if frontend != nil {
		if entries, err := fs.ReadDir(frontend, "."); err == nil {
			for _, e := range entries {
				if e.IsDir() || path.Ext(e.Name()) != ".html" {
					continue
				}
				if data, err := fs.ReadFile(frontend, e.Name()); err == nil {
					docs = append(docs, data)
				}
			}
		}
	}
	return inlineScriptHashes(docs...)
}

// contentSecurityPolicy builds the header value for the given inline-script
// hashes.
func contentSecurityPolicy(scriptHashes []string) string {
	script := append([]string{"'self'", "'unsafe-eval'"}, scriptHashes...)
	directives := []string{
		"default-src 'self'",
		"script-src " + strings.Join(script, " "),
		"script-src-attr 'none'",
		"style-src 'self' 'unsafe-inline'",
		"img-src 'self' data: http: https:",
		"font-src 'self' data:",
		"connect-src 'self'",
		"worker-src 'self'",
		"frame-src 'none'",
		"form-action 'self'",
		"frame-ancestors 'none'",
		"object-src 'none'",
		"base-uri 'self'",
	}
	return strings.Join(directives, "; ")
}
