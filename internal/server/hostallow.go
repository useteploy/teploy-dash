package server

// hostallow.go — audit D-6 (2026-12): the Host names a dashboard answers to.
//
// sameOrigin compares a browser request's Origin with the request's own
// Host, and nothing checked that Host. A page at http://attacker.example:3456
// whose name resolves to 127.0.0.1 (DNS rebinding) therefore made
// same-origin fetches to a loopback --no-auth Dash: every origin check
// passed and the page drove the full API, no session needed. The Host
// header is the one thing that still tells such a request apart, and only
// the listener is in a position to check it.
//
// Rule: with --no-auth every request's Host must be a loopback name —
// localhost, anything under .localhost, 127.0.0.0/8, ::1 — or a name listed
// in TEPLOY_DASH_ALLOWED_HOSTS. With authentication on, the check runs only
// when that variable is set (opt-in hardening: a rebind can then reach
// neither the pre-auth routes nor anything else under another name); unset,
// an authenticated dashboard answers to whatever name it was reached by, as
// before.

import (
	"net"
	"net/http"
	"strings"
)

// AllowedHostsEnv lists extra Host names (with or without a port) the
// dashboard answers to. Always enforced with --no-auth; with authentication
// on, setting it is what turns the check on.
const AllowedHostsEnv = "TEPLOY_DASH_ALLOWED_HOSTS"

// hostPolicy decides whether a request's Host header names this server. A
// nil policy accepts every Host.
type hostPolicy struct {
	extra map[string]bool
}

// newHostPolicy builds the policy for the given mode. noAuth always yields
// a policy (loopback names only when raw is empty); with authentication on,
// the policy is nil unless raw names at least one host.
func newHostPolicy(noAuth bool, raw string) *hostPolicy {
	extra := parseAllowedHosts(raw)
	if extra == nil && !noAuth {
		return nil
	}
	return &hostPolicy{extra: extra}
}

// parseAllowedHosts reads the comma-separated TEPLOY_DASH_ALLOWED_HOSTS
// list. Each entry is a host name or IP literal, with an optional port
// (which is ignored: the comparison is by name). Blank entries are dropped;
// an empty list is nil.
func parseAllowedHosts(raw string) map[string]bool {
	var out map[string]bool
	for _, part := range strings.Split(raw, ",") {
		if name := canonicalHost(hostName(strings.TrimSpace(part))); name != "" {
			if out == nil {
				out = map[string]bool{}
			}
			out[name] = true
		}
	}
	return out
}

// allows reports whether the request's Host header names this server.
// An absent Host (HTTP/1.0, curl --http1.0 --header) comes from no browser
// and cannot carry a rebinding page's origin, so it is accepted.
func (p *hostPolicy) allows(hostport string) bool {
	if p == nil || hostport == "" {
		return true
	}
	name := hostName(hostport)
	return isLoopbackHost(name) || p.extra[canonicalHost(name)]
}

// hostName returns the host part of a Host header value, brackets removed.
// Anything that is neither host:port nor a bare host is returned as is, so
// it fails the loopback and list checks rather than being repaired.
func hostName(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return strings.Trim(hostport, "[]")
}

// canonicalHost lower-cases a host name and drops its fully-qualified
// trailing dot, so "Dash.Example.com." and "dash.example.com" are one entry.
func canonicalHost(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

// isLoopbackHost reports whether name is the loopback interface by another
// spelling: a loopback IP literal, "localhost", or a name under it (which
// browsers and resolvers treat as loopback).
func isLoopbackHost(name string) bool {
	if ip := net.ParseIP(name); ip != nil {
		return ip.IsLoopback()
	}
	name = canonicalHost(name)
	return name == "localhost" || strings.HasSuffix(name, ".localhost")
}

// guardHost refuses requests whose Host the policy does not allow, before
// any route, the session gate or a body read runs. 421 Misdirected Request:
// the server is up and healthy, it is just not the origin this request
// named. Nothing of the request is echoed back.
func guardHost(next http.Handler, policy *hostPolicy) http.Handler {
	if policy == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !policy.allows(r.Host) {
			http.Error(w, "misdirected request: this dashboard does not answer to that Host name "+
				"(without --no-auth it accepts only localhost, 127.0.0.1 and ::1, plus names listed in "+
				AllowedHostsEnv+")", http.StatusMisdirectedRequest)
			return
		}
		next.ServeHTTP(w, r)
	})
}
