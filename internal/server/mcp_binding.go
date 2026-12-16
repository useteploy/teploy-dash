package server

// mcp_binding.go — audit D-2 (2026-12): an MCP token is bound to the
// account that minted it.
//
//   - Mint: a token may only carry capabilities the minting account holds.
//   - Every request: the token is re-checked against its creator's LIVE
//     row. A creator that no longer exists means the token no longer
//     authenticates; a creator whose role or capability set was narrowed
//     narrows the token with it (effective set = token ∩ creator).
//   - Account deletion revokes the creator's tokens outright, and a role or
//     capability change revokes the tokens the new set no longer covers, so
//     the token list shows what is actually usable.

import (
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/useteploy/teploy-dash/internal/caps"
	"github.com/useteploy/teploy-dash/internal/mcp"
)

const (
	mcpCreatorLocal = "local"
	mcpCreatorSSO   = "sso"
)

// mcpTokenCreator resolves the account a token is bound to. bound is false
// for a token with no recorded or inferable creator (minted on a dashboard
// without accounts, or before attribution existed); such tokens keep their
// pre-binding behaviour. alive reports whether the bound account still
// exists, and ceiling is its live capability set. Caller holds credMu.
func (g *authGate) mcpTokenCreatorLocked(t mcp.Token) (bound, alive bool, ceiling caps.Set) {
	switch t.CreatorKind {
	case mcpCreatorLocal:
		if u := g.users[t.CreatorSubject]; u != nil {
			return true, true, capabilitiesForProfile(u.CapabilityProfile, u.Capabilities, u.Role)
		}
		return true, false, nil
	case mcpCreatorSSO:
		if p := g.oidcPrincipals[t.CreatorSubject]; p != nil {
			return true, true, capabilitiesForProfile(p.CapabilityProfile, p.Capabilities, p.Role)
		}
		return true, false, nil
	case "":
		// Minted before the binding: CreatedBy is the minting account's
		// label (a local username, or an SSO principal's username).
		label := strings.TrimSpace(t.CreatedBy)
		if label == "" || label == "local" {
			return false, false, nil
		}
		if u := g.users[label]; u != nil {
			return true, true, capabilitiesForProfile(u.CapabilityProfile, u.Capabilities, u.Role)
		}
		subjects := make([]string, 0, 1)
		for sub, p := range g.oidcPrincipals {
			if p != nil && p.Username == label {
				subjects = append(subjects, sub)
			}
		}
		if len(subjects) == 0 {
			// A named creator that no longer exists: the account was
			// removed, so its tokens go with it.
			return true, false, nil
		}
		sort.Strings(subjects)
		p := g.oidcPrincipals[subjects[0]]
		return true, true, capabilitiesForProfile(p.CapabilityProfile, p.Capabilities, p.Role)
	default:
		// An unknown creator kind is a record this build cannot vouch for.
		return true, false, nil
	}
}

// authorizeMCPToken is the MCP handler's per-request check (installed in
// initMCP). With accounts off there is no creator to check against.
func (s *Server) authorizeMCPToken(t mcp.Token) (mcp.Token, bool) {
	if s.gate == nil {
		return t, true
	}
	s.gate.credMu.RLock()
	bound, alive, ceiling := s.gate.mcpTokenCreatorLocked(t)
	s.gate.credMu.RUnlock()
	if !bound {
		return t, true
	}
	if !alive {
		return mcp.Token{}, false
	}
	granted := t.CapabilitySet().Sorted()
	effective := make([]string, 0, len(granted))
	for _, c := range granted {
		if ceiling.Allow(c) {
			effective = append(effective, c)
		}
	}
	// An explicit (possibly empty) list: never nil, which would read as a
	// legacy token and widen back to the read_only-derived default.
	t.Capabilities = effective
	return t, true
}

// mintCreator returns the binding for a token minted on r, and the
// capabilities the minting account may delegate. ok is false when the
// request carries no account (accounts off): no binding, no ceiling.
func mintCreator(r *http.Request) (kind, subject string, held caps.Set, ok bool) {
	si, found := currentUser(r)
	if !found || si == nil {
		return "", "", nil, false
	}
	kind = mcpCreatorSSO
	if si.local {
		kind = mcpCreatorLocal
	}
	return kind, si.sub, si.caps, true
}

// revokeCreatorMCPTokens revokes the tokens bound to one account that the
// account can no longer back: all of them when keep is nil (the account
// was deleted), otherwise those holding a capability outside keep (a role
// or capability change narrowed the account). Each revocation is audited
// under actor (the label the audit trail shows for who triggered it).
func (s *Server) revokeCreatorMCPTokens(actor, kind, subject string, keep caps.Set, reason string) {
	if s.mcpTokens == nil || subject == "" {
		return
	}
	match := func(t mcp.Token) bool {
		belongs := (t.CreatorKind == kind && t.CreatorSubject == subject) ||
			(t.CreatorKind == "" && kind == mcpCreatorLocal && strings.TrimSpace(t.CreatedBy) == subject)
		if !belongs {
			return false
		}
		if keep == nil {
			return true
		}
		return len(keep.Missing(t.CapabilitySet().Sorted())) > 0
	}
	removed, err := s.mcpTokens.DeleteWhere(match)
	if err != nil {
		s.auditAs(actor, "mcp.token.revoke", "account/"+subject, "revoking tokens after %s failed: %v", reason, err)
		return
	}
	for _, t := range removed {
		s.auditAs(actor, "mcp.token.revoke", "mcp-token/"+t.ID, "name=%q; revoked: %s", t.Name, reason)
	}
}

// liveLocalCapabilities returns a local account's current capability set
// (nil when the account does not exist).
func (g *authGate) liveLocalCapabilities(username string) caps.Set {
	g.credMu.RLock()
	defer g.credMu.RUnlock()
	if u := g.users[username]; u != nil {
		return capabilitiesForProfile(u.CapabilityProfile, u.Capabilities, u.Role)
	}
	return nil
}

// liveSSOCapabilities returns an SSO principal's current capability set
// (nil when the principal does not exist).
func (g *authGate) liveSSOCapabilities(subject string) caps.Set {
	g.credMu.RLock()
	defer g.credMu.RUnlock()
	if p := g.oidcPrincipals[subject]; p != nil {
		return capabilitiesForProfile(p.CapabilityProfile, p.Capabilities, p.Role)
	}
	return nil
}

// revokeSSOCreatorTokensOnRoleChange is the gate's onSSORoleChanged hook
// (audit D-2). A local account's role changes inside dash, where the
// handlers revoke right away; an SSO role change arrives with a sign-in,
// so this is where those tokens go. The audit entry is attributed to the
// principal who signed in, by its display name.
func (s *Server) revokeSSOCreatorTokensOnRoleChange(subject, from, to string) {
	s.gate.credMu.RLock()
	actor := ""
	if p := s.gate.oidcPrincipals[subject]; p != nil {
		actor = p.Username
	}
	s.gate.credMu.RUnlock()
	if actor == "" {
		actor = subject
	}
	s.revokeCreatorMCPTokens(actor, mcpCreatorSSO, subject, s.gate.liveSSOCapabilities(subject),
		fmt.Sprintf("the creating account's role changed at sign-in (%s -> %s)", from, to))
}
