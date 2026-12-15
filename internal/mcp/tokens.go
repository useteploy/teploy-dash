// Package mcp implements teploy-dash's Model Context Protocol server: a
// bearer-token-authenticated JSON-RPC endpoint exposing a curated set of
// read and action tools to AI clients (Claude Code, Cursor, any MCP client).
//
// Sync-safety design: MCP introduces NO deployment state of its own. Read
// tools consult the same server state files the dashboard reads; action
// tools delegate to the teploy CLI binary exactly like the UI buttons do,
// so the CLI's deploy lock and server-side state files remain the single
// source of truth for terminal, UI, webhook, and MCP alike. The only state
// owned here is the token file — auth material, not deployment state.
package mcp

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/useteploy/teploy-dash/internal/caps"
	"github.com/useteploy/teploy-dash/internal/durable"
)

// Token is one MCP access token. Only the SHA-256 of the secret is stored;
// the plaintext is shown once at creation.
//
// X03: Capabilities is the token's explicit capability set. nil marks a
// pre-X03 token, whose permissions derive from ReadOnly: a full token gets
// the operator preset minus secrets (the whole MCP surface as it stood
// before X03, logs included); a read-only token gets view.metadata only.
// That second half is a NARROWING, not the pre-X03 behaviour: before the
// matrix a read-only token could call every read tool, and the read tools
// then included teploy_app_logs. Since v0.1.17 logs need view.logs, which a
// read-only token does not hold — a token that must read logs over MCP is
// minted (or re-minted) with view.logs. Tokens minted after X03 always
// record their set.
type Token struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Hash     string `json:"hash"` // hex sha256 of the plaintext
	ReadOnly bool   `json:"read_only"`
	// CreatedBy names the account that minted the token — the audit trail's
	// actor label (a username, "local" on a dashboard without accounts), so
	// an action performed with the token can be traced to who delegated it.
	// Attribution only: it grants nothing. Empty on tokens minted before the
	// field existed.
	CreatedBy string `json:"created_by,omitempty"`
	// CreatorKind ("local" or "sso") and CreatorSubject (the account's
	// stable key: a local username, or an SSO principal's issuer-namespaced
	// subject) bind the token to the account that minted it (audit D-2,
	// 2026-12). Dash checks the binding on every request: a token whose
	// creator is gone stops authenticating, and its capabilities are capped
	// at the creator's live set. Empty on tokens minted before the binding
	// existed (see Server.authorizeMCPToken for how those resolve).
	CreatorKind    string   `json:"creator_kind,omitempty"`
	CreatorSubject string   `json:"creator_subject,omitempty"`
	Capabilities   []string `json:"capabilities,omitempty"`
	// Servers and Apps are optional target scope restrictions. When both are
	// empty, the token is unscoped (all servers and apps, exact prior
	// behaviour). When either is set, a target (server, app) is in scope iff
	// server is listed in Servers OR "server/app" is listed in Apps; a
	// server-only target (empty app) is in scope iff server is in Servers; a
	// server appears in teploy_list_servers iff it is in Servers or hosts at
	// least one entry in Apps.
	Servers   []string   `json:"servers,omitempty"`
	Apps      []string   `json:"apps,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	LastUsed  time.Time  `json:"last_used,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

// Expired reports whether the token has an expiry that has passed at now.
// Tokens without an expiry (nil or zero ExpiresAt) never expire.
func (t Token) Expired(now time.Time) bool {
	return t.ExpiresAt != nil && !t.ExpiresAt.IsZero() && !now.Before(*t.ExpiresAt)
}

// IsScoped reports whether the token carries any server or app scope
// restriction. Existing tokens with neither field set are unscoped.
func (t Token) IsScoped() bool {
	return len(t.Servers) > 0 || len(t.Apps) > 0
}

// AllowsServer reports whether the token permits server-wide access to server
// (e.g. any app on server, or server-only operations with no app).
func (t Token) AllowsServer(server string) bool {
	if !t.IsScoped() {
		return true
	}
	if server == "" {
		return false
	}
	for _, s := range t.Servers {
		if s == server {
			return true
		}
	}
	return false
}

// AllowsApp reports whether the token permits access to (server, app).
func (t Token) AllowsApp(server, app string) bool {
	if !t.IsScoped() {
		return true
	}
	if server == "" || app == "" {
		return false
	}
	if t.AllowsServer(server) {
		return true
	}
	for _, entry := range t.Apps {
		s, a, ok := strings.Cut(entry, "/")
		if ok && s == server && a == app && a != "" && !strings.Contains(a, "/") {
			return true
		}
	}
	return false
}

// AllowsTarget reports whether the token permits access to (server, app).
// An app-level target (app != "") matches either a whole-server grant or a
// specific "server/app" grant; a server-only target (app == "") requires a
// whole-server grant (or an unscoped token).
func (t Token) AllowsTarget(server, app string) bool {
	if !t.IsScoped() {
		return true
	}
	if server == "" {
		return false
	}
	if app == "" {
		return t.AllowsServer(server)
	}
	return t.AllowsApp(server, app)
}

// CanSeeServer reports whether server should be visible to this token in
// server listings: true if the token is unscoped, lists server in Servers, or
// lists at least one app on server in Apps.
func (t Token) CanSeeServer(server string) bool {
	if !t.IsScoped() {
		return true
	}
	if server == "" {
		return false
	}
	if t.AllowsServer(server) {
		return true
	}
	for _, entry := range t.Apps {
		s, a, ok := strings.Cut(entry, "/")
		if ok && s == server && a != "" && !strings.Contains(a, "/") {
			return true
		}
	}
	return false
}

func cloneToken(t Token) Token {
	if t.Capabilities != nil {
		t.Capabilities = append([]string(nil), t.Capabilities...)
	}
	if t.Servers != nil {
		t.Servers = append([]string(nil), t.Servers...)
	}
	if t.Apps != nil {
		t.Apps = append([]string(nil), t.Apps...)
	}
	if t.ExpiresAt != nil {
		exp := *t.ExpiresAt
		t.ExpiresAt = &exp
	}
	return t
}

// CapabilitySet resolves the token's effective capabilities. A legacy (nil
// Capabilities) full token gets the operator preset minus secrets — the
// whole MCP tool surface as it stood before X03. A legacy read-only token
// gets ViewerDefault (view.metadata only): since v0.1.17 that leaves out
// view.logs, so it cannot read container logs (see the Token type).
func (t Token) CapabilitySet() caps.Set {
	if t.Capabilities == nil {
		if t.ReadOnly {
			return caps.ViewerDefault()
		}
		return caps.OperatorDefault()
	}
	return caps.NewSet(t.Capabilities...)
}

// TokenStore persists MCP tokens as a small JSON file in the dash data dir
// (same category as auth.json — deliberately NOT in the monitor store, which
// may live in Nucleus; auth material stays local to the dash host).
type TokenStore struct {
	path string

	mu            sync.Mutex
	tokens        []Token
	lastUsedFlush time.Time
	now           func() time.Time
}

func (s *TokenStore) clock() time.Time {
	if s.now != nil {
		return s.now().UTC()
	}
	return time.Now().UTC()
}

// Now returns the current UTC time from the store's clock.
func (s *TokenStore) Now() time.Time {
	s.mu.Lock()
	fn := s.now
	s.mu.Unlock()
	if fn != nil {
		return fn().UTC()
	}
	return time.Now().UTC()
}

// SetClock replaces the clock used for expiry checks and mint timestamps
// (intended for deterministic tests). Passing nil restores time.Now.
func (s *TokenStore) SetClock(fn func() time.Time) {
	s.mu.Lock()
	s.now = fn
	s.mu.Unlock()
}

// NewTokenStore loads (or lazily creates) the token file.
func NewTokenStore(dataDir string) (*TokenStore, error) {
	s := &TokenStore{path: filepath.Join(dataDir, "mcp-tokens.json")}
	data, err := os.ReadFile(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return s, nil
		}
		return nil, fmt.Errorf("reading %s: %w", s.path, err)
	}
	if err := json.Unmarshal(data, &s.tokens); err != nil {
		return nil, fmt.Errorf("parsing %s: %w", s.path, err)
	}
	return s, nil
}

const tokenPrefix = "tpd_"

// DefaultCapabilities is the set a token gets when no explicit list is
// given: the operator preset minus secrets for a full token (metadata reads,
// deploy and mutate actions, logs — NO value revelation; no MCP tool returns
// secret values), view.metadata alone for a read-only token.
func DefaultCapabilities(readOnly bool) []string {
	defaults := caps.OperatorDefault()
	if readOnly {
		defaults = caps.ViewerDefault()
	}
	return defaults.Sorted()
}

// Create mints a token with the default capability set for its read-only
// flag, by an unknown creator.
func (s *TokenStore) Create(name string, readOnly bool) (string, Token, error) {
	return s.CreateWithCapabilities(name, DefaultCapabilities(readOnly))
}

// CreateWithCapabilities mints a token with an EXPLICIT capability set, by
// an unknown creator. See Mint for the rules.
func (s *TokenStore) CreateWithCapabilities(name string, capabilities []string) (string, Token, error) {
	return s.Mint(name, capabilities, "")
}

// MintOptions configures optional expiry and server/app scope on a new token.
// The zero value produces an unscoped token with no expiry.
type MintOptions struct {
	ExpiresAt *time.Time
	Servers   []string
	Apps      []string // each "server/app"
	// CreatorKind and CreatorSubject bind the token to the minting account
	// (see Token). Both empty on a dashboard without accounts.
	CreatorKind    string
	CreatorSubject string
}

var scopeIdentifierPattern = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

func validScopeIdentifier(v string) bool {
	return v != "" && v != "." && v != ".." && !strings.HasPrefix(v, "-") && scopeIdentifierPattern.MatchString(v)
}

func normalizeServerScope(list []string) ([]string, error) {
	if len(list) == 0 {
		return nil, nil
	}
	seen := make(map[string]bool, len(list))
	out := make([]string, 0, len(list))
	for _, raw := range list {
		name := strings.TrimSpace(raw)
		if !validScopeIdentifier(name) {
			return nil, fmt.Errorf("invalid server scope %q: must be a server name", raw)
		}
		if !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out, nil
}

func normalizeAppScope(list []string) ([]string, error) {
	if len(list) == 0 {
		return nil, nil
	}
	seen := make(map[string]bool, len(list))
	out := make([]string, 0, len(list))
	for _, raw := range list {
		pair := strings.TrimSpace(raw)
		server, app, ok := strings.Cut(pair, "/")
		if !ok || !validScopeIdentifier(server) || !validScopeIdentifier(app) {
			return nil, fmt.Errorf("invalid app scope %q: must be server/app", raw)
		}
		canonical := server + "/" + app
		if !seen[canonical] {
			seen[canonical] = true
			out = append(out, canonical)
		}
	}
	sort.Strings(out)
	return out, nil
}

// maxExpiryDays bounds day-suffix durations so int64 duration math cannot
// overflow.
const maxExpiryDays = 100 * 365
const maxExpiryDuration = maxExpiryDays * 24 * time.Hour

// ParseExpiryDuration parses a relative token lifetime such as "24h", "7d",
// "30d", or any positive Go duration string up to 100 years.
func ParseExpiryDuration(raw string) (time.Duration, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, fmt.Errorf("expiry duration is empty")
	}
	if strings.HasSuffix(s, "d") {
		num := strings.TrimSuffix(s, "d")
		days, err := strconv.ParseInt(num, 10, 64)
		if err != nil || days <= 0 || days > maxExpiryDays {
			return 0, fmt.Errorf("invalid expires_in %q: use a positive duration such as 24h, 7d, or 30d", raw)
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 || d > maxExpiryDuration {
		return 0, fmt.Errorf("invalid expires_in %q: use a positive duration such as 24h, 7d, or 30d", raw)
	}
	return d, nil
}

// Mint is the unscoped, no-expiry mint path: a token with an EXPLICIT
// capability set, created by createdBy ("" when unknown; see Token.CreatedBy).
func (s *TokenStore) Mint(name string, capabilities []string, createdBy string) (string, Token, error) {
	return s.MintWithOptions(name, capabilities, createdBy, MintOptions{})
}

// MintWithOptions is the one mint path: a token with an EXPLICIT capability
// set, created by createdBy, with optional expiry and server/app scope. An
// empty capability set is rejected: it would round-trip through the omitted
// JSON field back to the legacy full default — a silent widening. The
// plaintext is returned here and only here; the store keeps its hash.
func (s *TokenStore) MintWithOptions(name string, capabilities []string, createdBy string, opts MintOptions) (string, Token, error) {
	if name == "" {
		return "", Token{}, fmt.Errorf("token name is required")
	}
	if len(capabilities) == 0 {
		return "", Token{}, fmt.Errorf("a token needs at least one capability")
	}
	if err := caps.Validate(capabilities); err != nil {
		return "", Token{}, err
	}
	servers, err := normalizeServerScope(opts.Servers)
	if err != nil {
		return "", Token{}, err
	}
	apps, err := normalizeAppScope(opts.Apps)
	if err != nil {
		return "", Token{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock()

	var expiresAt *time.Time
	if opts.ExpiresAt != nil {
		exp := opts.ExpiresAt.UTC()
		if exp.IsZero() || !exp.After(now) {
			return "", Token{}, fmt.Errorf("expires_at must be in the future")
		}
		expiresAt = &exp
	}

	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", Token{}, err
	}
	plaintext := tokenPrefix + base64.RawURLEncoding.EncodeToString(raw)

	id := make([]byte, 6)
	if _, err := rand.Read(id); err != nil {
		return "", Token{}, err
	}
	granted := caps.NewSet(capabilities...)
	t := Token{
		ID:             hex.EncodeToString(id),
		Name:           name,
		Hash:           hashToken(plaintext),
		ReadOnly:       !granted.Allow(caps.ExecuteDeploy) && !granted.Allow(caps.ExecuteMutate),
		CreatedBy:      createdBy,
		CreatorKind:    opts.CreatorKind,
		CreatorSubject: opts.CreatorSubject,
		Capabilities:   caps.Normalize(capabilities),
		Servers:        servers,
		Apps:           apps,
		CreatedAt:      now,
		ExpiresAt:      expiresAt,
	}

	candidate := append(append([]Token(nil), s.tokens...), t)
	if err := s.saveLocked(candidate); err != nil {
		return "", Token{}, err
	}
	s.tokens = candidate
	return plaintext, cloneToken(t), nil
}

// List returns the token records (no secrets — only hashes, which are not
// reversible; the UI shows name/created/last-used).
func (s *TokenStore) List() []Token {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Token, len(s.tokens))
	for i, t := range s.tokens {
		out[i] = cloneToken(t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

// Lookup returns the record of the token with this id.
func (s *TokenStore) Lookup(id string) (Token, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.tokens {
		if t.ID == id {
			return cloneToken(t), true
		}
	}
	return Token{}, false
}

// Delete revokes a token by id. The candidate slice is persisted BEFORE the
// live state changes (A20): the old order removed the token first and saved
// second, so a failed save left the process denying a token that a restart
// would happily accept again.
func (s *TokenStore) Delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, t := range s.tokens {
		if t.ID == id {
			candidate := make([]Token, 0, len(s.tokens)-1)
			candidate = append(candidate, s.tokens[:i]...)
			candidate = append(candidate, s.tokens[i+1:]...)
			if err := s.saveLocked(candidate); err != nil {
				return err
			}
			s.tokens = candidate
			return nil
		}
	}
	return fmt.Errorf("token not found")
}

// DeleteWhere revokes every token match selects, persisting before the live
// state changes (as Delete does), and returns the revoked records.
func (s *TokenStore) DeleteWhere(match func(Token) bool) ([]Token, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	kept := make([]Token, 0, len(s.tokens))
	var removed []Token
	for _, t := range s.tokens {
		if match(cloneToken(t)) {
			removed = append(removed, cloneToken(t))
			continue
		}
		kept = append(kept, t)
	}
	if len(removed) == 0 {
		return nil, nil
	}
	if err := s.saveLocked(kept); err != nil {
		return nil, err
	}
	s.tokens = kept
	return removed, nil
}

// lastUsedFlushInterval bounds how often Verify persists usage telemetry.
// Writing the whole token file on every successful MCP request turned
// authentication traffic into disk traffic under the store mutex (A20);
// LastUsed is best-effort, so it is flushed at most this often.
const lastUsedFlushInterval = time.Minute

// Verify checks a presented plaintext token. Brute force is not a practical
// concern (256-bit secrets, constant-time compare), so there is no lockout.
// An expired token is rejected without updating LastUsed. A valid hit updates
// LastUsed in memory and flushes it to disk at most once per minute.
func (s *TokenStore) Verify(plaintext string) (Token, bool) {
	h := hashToken(plaintext)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock()
	for i := range s.tokens {
		if subtle.ConstantTimeCompare([]byte(s.tokens[i].Hash), []byte(h)) == 1 {
			if s.tokens[i].Expired(now) {
				return Token{}, false
			}
			s.tokens[i].LastUsed = now
			if now.Sub(s.lastUsedFlush) >= lastUsedFlushInterval {
				s.lastUsedFlush = now
				_ = s.saveLocked(s.tokens)
			}
			return cloneToken(s.tokens[i]), true
		}
	}
	return Token{}, false
}

func (s *TokenStore) saveLocked(tokens []Token) error {
	data, err := json.MarshalIndent(tokens, "", "  ")
	if err != nil {
		return err
	}
	// F004: durable unique-temp replacement (sync + rename + dir sync) — a
	// revoked token could previously reappear after a crash, and the fixed
	// .tmp name let concurrent saves clobber each other's temporary file.
	return durable.Replace(s.path, data, 0600)
}

func hashToken(plaintext string) string {
	sum := sha256.Sum256([]byte(plaintext))
	return hex.EncodeToString(sum[:])
}
