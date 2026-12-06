package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func sessionsGateMux(g *authGate) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/apps", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	return g.wrap(mux)
}

func doWithToken(h http.Handler, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", "/api/apps", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

func setSessionExp(g *authGate, token string, exp time.Time) {
	g.sessMu.Lock()
	g.sessions[hashSessionToken(token)].exp = exp
	g.saveSessionsLocked()
	g.sessMu.Unlock()
}

func TestSessions_SurviveRestartAndStoreOnlyHashes(t *testing.T) {
	dir := t.TempDir()
	credFile := filepath.Join(dir, "auth.json")
	g := newAuthGate("", "", credFile)
	if err := g.createUser("alice", "password123", RoleAdmin); err != nil {
		t.Fatal(err)
	}
	token := g.newSession("alice", RoleAdmin)

	path := filepath.Join(dir, "sessions.json")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("sessions file not written: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Errorf("sessions file mode = %o, want 600", info.Mode().Perm())
	}
	data, _ := os.ReadFile(path)
	if strings.Contains(string(data), token) {
		t.Fatal("raw session token stored on disk")
	}
	if !strings.Contains(string(data), hashSessionToken(token)) {
		t.Fatal("token hash missing from sessions file")
	}

	reopened := newAuthGate("", "", credFile)
	if w := doWithToken(sessionsGateMux(reopened), token); w.Code != 200 {
		t.Fatalf("session after restart: got %d, want 200", w.Code)
	}
}

func TestSessions_LogoutAndUserWipePersist(t *testing.T) {
	dir := t.TempDir()
	credFile := filepath.Join(dir, "auth.json")
	g := newAuthGate("", "", credFile)
	if err := g.createUser("alice", "password123", RoleAdmin); err != nil {
		t.Fatal(err)
	}
	a := g.newSession("alice", RoleAdmin)
	b := g.newSession("alice", RoleAdmin)
	g.deleteSession(a)
	reopened := newAuthGate("", "", credFile)
	if w := doWithToken(sessionsGateMux(reopened), a); w.Code != 401 {
		t.Fatalf("logged-out session after restart: got %d, want 401", w.Code)
	}
	g.deleteUserSessions("alice")
	reopened = newAuthGate("", "", credFile)
	if w := doWithToken(sessionsGateMux(reopened), b); w.Code != 401 {
		t.Fatalf("wiped session after restart: got %d, want 401", w.Code)
	}
}

func TestSessions_SlidingRenewal(t *testing.T) {
	dir := t.TempDir()
	credFile := filepath.Join(dir, "auth.json")
	g := newAuthGate("", "", credFile)
	if err := g.createUser("alice", "password123", RoleAdmin); err != nil {
		t.Fatal(err)
	}
	token := g.newSession("alice", RoleAdmin)
	h := sessionsGateMux(g)

	// Fresh session: no renewal, no cookie churn.
	if w := doWithToken(h, token); w.Code != 200 || len(w.Result().Cookies()) != 0 {
		t.Fatalf("fresh session: code %d, cookies %v (want 200, none)", w.Code, w.Result().Cookies())
	}

	// Two days old: renewed to now+30d and the cookie is re-set.
	setSessionExp(g, token, time.Now().Add(sessionTTL-48*time.Hour))
	w := doWithToken(h, token)
	if w.Code != 200 {
		t.Fatalf("aged session: got %d", w.Code)
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Value != token || cookies[0].MaxAge < int(sessionTTL.Seconds())-5 || cookies[0].MaxAge > int(sessionTTL.Seconds()) {
		t.Fatalf("renewal cookie = %+v, want same token with 30d Max-Age", cookies)
	}
	si, _ := g.lookupSession(token)
	if time.Until(si.exp) < sessionTTL-time.Minute {
		t.Fatalf("expiry not slid: %v left", time.Until(si.exp))
	}
	// The renewal is persisted.
	reopened := newAuthGate("", "", credFile)
	rsi, ok := reopened.lookupSession(token)
	if !ok || time.Until(rsi.exp) < sessionTTL-time.Minute {
		t.Fatal("renewed expiry not persisted")
	}
}

func TestSessions_ExpiredRejectedAndDroppedOnLoad(t *testing.T) {
	dir := t.TempDir()
	credFile := filepath.Join(dir, "auth.json")
	g := newAuthGate("", "", credFile)
	if err := g.createUser("alice", "password123", RoleAdmin); err != nil {
		t.Fatal(err)
	}
	token := g.newSession("alice", RoleAdmin)
	g.sessMu.Lock()
	g.sessions[hashSessionToken(token)].exp = time.Now().Add(-time.Second)
	g.sessMu.Unlock()
	if w := doWithToken(sessionsGateMux(g), token); w.Code != 401 {
		t.Fatalf("expired session: got %d, want 401", w.Code)
	}
	// An expired entry still on disk (written before it lapsed) is dropped
	// at load.
	stale, _ := json.Marshal(sessionsFileFormat{Sessions: map[string]persistedSession{
		hashSessionToken(token): {Sub: "alice", User: "alice", Role: RoleAdmin, Exp: time.Now().Add(-time.Second), Epoch: 1, Local: true},
	}})
	if err := os.WriteFile(filepath.Join(dir, "sessions.json"), stale, 0600); err != nil {
		t.Fatal(err)
	}
	reopened := newAuthGate("", "", credFile)
	reopened.sessMu.Lock()
	n := len(reopened.sessions)
	reopened.sessMu.Unlock()
	if n != 0 {
		t.Fatal("expired session loaded after restart")
	}
}

func TestSessions_RevokedEpochRejectedAfterRestart(t *testing.T) {
	dir := t.TempDir()
	credFile := filepath.Join(dir, "auth.json")
	g := newAuthGate("", "", credFile)
	if err := g.createUser("alice", "password123", RoleAdmin); err != nil {
		t.Fatal(err)
	}
	token := g.newSession("alice", RoleAdmin)

	// Simulate a revocation that bumped the epoch but whose in-memory wipe
	// never reached the sessions file (e.g. a crash): the persisted session
	// must still die on the epoch check.
	data, err := os.ReadFile(filepath.Join(dir, "sessions.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := g.setPassword("alice", "newpassword123"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sessions.json"), data, 0600); err != nil {
		t.Fatal(err)
	}

	reopened := newAuthGate("", "", credFile)
	h := sessionsGateMux(reopened)
	// Age it so the renewal path would fire if validation were skipped.
	setSessionExp(reopened, token, time.Now().Add(sessionTTL-48*time.Hour))
	w := doWithToken(h, token)
	if w.Code != 401 {
		t.Fatalf("revoked-epoch session after restart: got %d, want 401", w.Code)
	}
	if len(w.Result().Cookies()) != 0 {
		t.Fatal("revoked session had its cookie renewed")
	}
}

func setSessionCreated(g *authGate, token string, created time.Time) {
	g.sessMu.Lock()
	g.sessions[hashSessionToken(token)].created = created
	g.saveSessionsLocked()
	g.sessMu.Unlock()
}

// The idle-sliding renewal never carries a session past created+30d, and a
// session past that absolute deadline is rejected however recently it was used.
func TestSessions_AbsoluteLifetimeCap(t *testing.T) {
	dir := t.TempDir()
	credFile := filepath.Join(dir, "auth.json")
	g := newAuthGate("", "", credFile)
	if err := g.createUser("alice", "password123", RoleAdmin); err != nil {
		t.Fatal(err)
	}
	token := g.newSession("alice", RoleAdmin)
	h := sessionsGateMux(g)

	// Issued 29 days ago, expiring within the hour: renewal is clamped to
	// the absolute deadline (about one more day), not a fresh 30 days.
	created := time.Now().Add(-29 * 24 * time.Hour)
	setSessionCreated(g, token, created)
	setSessionExp(g, token, time.Now().Add(time.Hour))
	w := doWithToken(h, token)
	if w.Code != 200 {
		t.Fatalf("capped renewal: got %d", w.Code)
	}
	si, _ := g.lookupSession(token)
	if hard := created.Add(sessionMaxLifetime); !si.exp.Equal(hard) {
		t.Fatalf("exp = %v, want clamped to %v", si.exp, hard)
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || cookies[0].MaxAge > int((25*time.Hour).Seconds()) {
		t.Fatalf("renewal cookie = %+v, want Max-Age clamped to the deadline", cookies)
	}

	// Past the absolute deadline: rejected even with a sliding expiry left.
	setSessionCreated(g, token, time.Now().Add(-sessionMaxLifetime-time.Minute))
	setSessionExp(g, token, time.Now().Add(sessionTTL))
	if w := doWithToken(h, token); w.Code != 401 {
		t.Fatalf("session past absolute lifetime: got %d, want 401", w.Code)
	}

	// A pre-cap file (no created) anchors the cap at its last renewal
	// (exp - legacy 30-day TTL) and is clamped on load.
	legacy := g.newSession("alice", RoleAdmin)
	g.sessMu.Lock()
	ps := map[string]persistedSession{}
	for k, si := range g.sessions {
		ps[k] = persistedSession{Sub: si.sub, User: si.user, Role: si.role, Exp: si.exp, Epoch: si.epoch, Local: si.local}
	}
	g.sessMu.Unlock()
	raw, _ := json.Marshal(sessionsFileFormat{Sessions: ps})
	if err := os.WriteFile(filepath.Join(dir, "sessions.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	reopened := newAuthGate("", "", credFile)
	lsi, ok := reopened.lookupSession(legacy)
	if !ok || lsi.created.IsZero() || lsi.exp.After(lsi.created.Add(sessionMaxLifetime)) {
		t.Fatalf("legacy session = %+v, %v", lsi, ok)
	}
}

func TestSessions_IdleTimeoutIsSevenDays(t *testing.T) {
	if sessionTTL != 7*24*time.Hour {
		t.Fatalf("sessionTTL = %v, want 7 days", sessionTTL)
	}
	if sessionMaxLifetime != 30*24*time.Hour {
		t.Fatalf("sessionMaxLifetime = %v, want 30 days", sessionMaxLifetime)
	}
	dir := t.TempDir()
	credFile := filepath.Join(dir, "auth.json")
	g := newAuthGate("", "", credFile)
	if err := g.createUser("alice", "password123", RoleAdmin); err != nil {
		t.Fatal(err)
	}
	token := g.newSession("alice", RoleAdmin)
	si, ok := g.lookupSession(token)
	if !ok || si.exp.Sub(si.created) != sessionTTL {
		t.Fatalf("new session exp-created = %v, want %v", si.exp.Sub(si.created), sessionTTL)
	}
	h := sessionsGateMux(g)

	// Idle for longer than seven days: rejected even though well within
	// the 30-day absolute cap.
	setSessionCreated(g, token, time.Now().Add(-8*24*time.Hour))
	setSessionExp(g, token, time.Now().Add(-24*time.Hour))
	if w := doWithToken(h, token); w.Code != 401 {
		t.Fatalf("session idle past 7 days: got %d, want 401", w.Code)
	}

	// Active sessions keep sliding in 7-day steps until the 30-day cap.
	active := g.newSession("alice", RoleAdmin)
	setSessionCreated(g, active, time.Now().Add(-20*24*time.Hour))
	setSessionExp(g, active, time.Now().Add(time.Hour))
	w := doWithToken(h, active)
	if w.Code != 200 {
		t.Fatalf("active session: got %d", w.Code)
	}
	asi, _ := g.lookupSession(active)
	if d := time.Until(asi.exp); d < sessionTTL-time.Minute || d > sessionTTL {
		t.Fatalf("renewed expiry in %v, want ~%v", d, sessionTTL)
	}
}

// A session persisted by a release with the 30-day sliding TTL (no created,
// exp up to 30 days out) still signs in after upgrade, with its expiry pulled
// in to the 7-day idle window and its cap anchored at exp-30d.
func TestSessions_LegacyThirtyDayExpiryMigrates(t *testing.T) {
	dir := t.TempDir()
	credFile := filepath.Join(dir, "auth.json")
	g := newAuthGate("", "", credFile)
	if err := g.createUser("alice", "password123", RoleAdmin); err != nil {
		t.Fatal(err)
	}
	token := g.newSession("alice", RoleAdmin)
	g.sessMu.Lock()
	ps := map[string]persistedSession{}
	legacyExp := time.Now().Add(29 * 24 * time.Hour)
	for k, si := range g.sessions {
		ps[k] = persistedSession{Sub: si.sub, User: si.user, Role: si.role, Exp: legacyExp, Epoch: si.epoch, Local: si.local}
	}
	g.sessMu.Unlock()
	raw, _ := json.Marshal(sessionsFileFormat{Sessions: ps})
	if err := os.WriteFile(filepath.Join(dir, "sessions.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	reopened := newAuthGate("", "", credFile)
	if w := doWithToken(sessionsGateMux(reopened), token); w.Code != 200 {
		t.Fatalf("legacy session after upgrade: got %d, want 200", w.Code)
	}
	lsi, ok := reopened.lookupSession(token)
	if !ok {
		t.Fatal("legacy session dropped")
	}
	if d := time.Until(lsi.exp); d > sessionTTL {
		t.Fatalf("legacy expiry in %v, want <= %v", d, sessionTTL)
	}
	if want := legacyExp.Add(-legacySessionTTL); !lsi.created.Equal(want) {
		t.Fatalf("legacy created = %v, want %v", lsi.created, want)
	}
}
