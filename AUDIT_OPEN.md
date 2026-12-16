# Open audit items

Unresolved findings for this repository from the ChatGPT-led audit series
(2026-09-09 through 2026-09-11 passes 1-5, the 2026-09-17/18 passes 6-8, and
the 2026-09-19 round-4 audit, pass 9, registered below). Fields are quoted
from the audit register; line references point at the review commits listed
per item where recorded.

Open items: 0 P2 improvements, deferred findings (design/architecture)
listed per pass below, 2 upstream (teploy-cli) items (both already fixed and
adopted), plus recorded residuals inside partially-fixed findings.

## 2026-12-15 infrastructure security audit — fixed, and what stays open

Branch `fix/security-audit-2026-12`. An audit of the live products (read-only;
the report lives outside this repository) raised seven findings against Dash.
They are numbered here as the audit numbers them; nothing below names a host,
address or path of the deployment.

Fixed:

- **D-1 (High) — `javascript:` link in the product switcher.** A fleet
  container's unauthenticated `/.well-known/teploy.json` could put any string
  into `dashboard_url`, which became the switcher's `href`. `dashboard_url`
  and `ingest_url` must now be absolute http(s) URLs without credentials
  (`validateShortcutURL`) when a document is read — the siblings probe, the
  Observe connect/plan fetch, and documents loaded from disk — and again in
  `teployNav`, the Observe hint and the connection view; every
  `TEPLOY_NAV_*_URL` gets the same check. The page binds those hrefs through
  `safeHttpURL`, and the other document fields are bounded text. Tests:
  `discovery_url_test.go`, `discovery_links.test.mjs` (both fail on `main`).
- **D-4 (Low) — no `script-src`.** The CSP now admits scripts from this origin
  and the sha256 of each inline `<script>` the binary ships (hashed from the
  embedded files), with `script-src-attr 'none'`. A `javascript:` link, an
  injected inline script and an inline handler are all blocked; checked in
  headless Chromium on every page and standalone page. `'unsafe-eval'`
  remains for the standard Alpine build — that is A10, below.
- **D-2 (Low) — MCP tokens uncapped and longer-lived than their creator.** A
  token can only be minted with capabilities its creator holds; the token
  records its creator, and every `/api/mcp` request re-checks the creator's
  live capabilities (effective set = token ∩ creator; a missing creator is a
  401). Deleting an account revokes its tokens; a role change, a custom
  capability change and narrow-to-preset revoke the tokens the new set no
  longer covers. An SSO role comes from the identity provider at sign-in, so
  that revocation happens at the sign-in that brings the new role.
- **X-2 (Medium) — session cookie readable by other apps on the same address
  (code half).** Over HTTPS the cookie is `__Host-teploy_dash_session`; over
  HTTP it keeps the old name; an existing session moves across on its next
  HTTPS request. The deployment half is below.
- **D-6 (Low) — DNS rebinding against `--no-auth`.** The serving paths now
  refuse (421) any request whose Host is not `localhost`, `*.localhost`,
  `127.0.0.0/8` or `::1` when authentication is off, plus names in
  `TEPLOY_DASH_ALLOWED_HOSTS`; with authentication on the check runs only
  when that variable is set. `hostallow_test.go`.
- **D-5 (Low) — dependency versions.** x/net v0.65.0, x/crypto v0.62.0,
  x/oauth2 v0.38.0 (and x/sync, x/sys, x/text as required). govulncheck
  reported 11 advisories in required modules before and none after.
- **B-1 (Low) — unsupported, unpinned base image.** Both Dockerfiles build
  the runtime stage from `alpine:3.24.4` by digest, run `apk upgrade`, and
  pin the Go builder by digest. The runtime package set is a named stage
  (`runtime-base`) that CI builds and scans with Trivy (advisory: HIGH and
  CRITICAL with a fix leave a yellow check, they do not block a release). A
  CI check fails on any `FROM` without a digest. Locally, Trivy found 3 HIGH
  and 1 MEDIUM OS advisories in an image built from the old Dockerfile and
  none in the new package set.

Still open, with the reason:

- **A10 — Alpine's CSP build.** D-4 keeps `'unsafe-eval'` because the
  standard Alpine build evaluates every `x-*` expression with the Function
  constructor; dropping it means declaring every component instead of using
  string expressions. Unchanged, still deferred. It does not admit inline
  script, inline handlers or `javascript:` URLs.
- **X-2, deployment half — Dash on its own hostname behind TLS.** The code
  can only scope the cookie once Dash is reached at a name no other app
  uses; until then the browser still sends the plain-HTTP cookie to every
  app on the same address. Operator work (README, "Run Dash on its own
  hostname"). The audit's post-quantum transport note (I-3) is the same
  work.
- **Bootstrap credential in deploy files (D-3).** Dash ignores
  `TEPLOY_DASH_PASSWORD` once `users.json` exists, so this is an operator
  step: change the password in Settings and remove the variable from the
  deploy file. Nothing to change in code.
- **The container runs as root (I-2).** Same as R64 below: needs a planned
  ownership migration of existing volumes and a scoped deploy user on the
  hosts.
- **The bundled CLI's `x/crypto/openpgp`.** That is teploy-cli's code; Dash
  itself imports only `bcrypt` and `ssh` from x/crypto. Belongs in the
  teploy-cli queue.
- **MCP tokens have no expiry unless one is chosen.** The audit noted it
  beside D-2. A default would silently expire tokens that long-running
  automations minted without one, so it needs a product decision rather than
  a fix in passing.
- **GitHub Actions are pinned by major tag** (`@v4`, `@v5`, `docker/*@v3`;
  the new `aquasecurity/trivy-action@0.36.0` by full version, not digest).
  A50/A60 residual, unchanged.
- **The new `image-scan` job has not run on GitHub yet.** Its build step and
  the digest check were run locally; the Trivy step only by hand (the same
  image and inputs through the Trivy container). The first pull request run
  is its real test.

## 2026-11-30 Release 2 / lane 2.2 — MCP token expiry, server/app scope, legacy `reveal.secrets` notice

Branch `feat/token-expiry-scope` (plan `_internal/PRODUCT_API_MCP_PLAN.md`,
Release 2 lane 2.2). Built:

- Optional token expiry on `POST /api/mcp-tokens` (`expires_at` RFC3339 or
  `expires_in`) and Settings → MCP; `TokenStore.Verify` rejects expired tokens
  on every MCP request (401) without touching `LastUsed`. Existing tokens have
  no expiry, keep working, and are labelled `no expiry` in the token list.
- Optional server (`servers`) and app (`apps`, `server/app` pairs) scope on
  MCP tokens. Unscoped tokens are unchanged. Scoped tokens filter
  `teploy_list_apps`, `teploy_list_servers`, and `teploy_list_monitors`; every
  target-taking tool enforces scope through `targetScopeError` /
  `operationVisibleTo` and returns the same not-found error an unknown target
  receives; idempotency replay cannot return an out-of-scope operation.
- `mcp.token.create` audit entries now record expiry and target scope.
- Settings shows admins a dismissible notice whenever a legacy-profile
  non-admin account still holds `reveal.secrets`, linking to
  `narrow-to-preset`; no automatic permission changes.

Closes the Release 1.1 residual below ("MCP tokens still have no server or app
scope and no expiry").

## 2026-11-30 Release 1.1 / lane 1.1 — MCP writes retry-safe, observable, audited

Branch `feat/mcp-ops-audit` (plan `_internal/PRODUCT_API_MCP_PLAN.md`,
Release 1.1 lane 1.1 and Release 0.3 item 0.3). Built:

- `teploy_get_operation`: one operation's record by id under `view.metadata`
  (the capability the HTTP read requires); an unknown id and one the token
  may not see answer the same not-found. The view drops the admitted SSH
  host/user, the admission sequence, and the admitting principal's subject
  (a person's identifier) and granted-at capability snapshot; an MCP
  token's `mcp-token/<id>` subject stays, as the id its audit entries carry.
- Optional `idempotency_key` on deploy, rollback, restart, stop, start and
  maintenance on/off — the operation service's own mechanism, resolved in
  the token's namespace. Closes the A19 residual and the A13 / D02
  "MCP key-passing" residuals.
- MCP maintenance rides the operation service like the dashboard's switch
  (journaled, cancelable, attributed to the token).
- Durable audit entries (`mcp.env.set`, `mcp.env.unset`, `mcp.app.lock`,
  `mcp.app.unlock`, `mcp.token.create`, `mcp.token.revoke`) in the store the
  HTTP writes use; tokens record the account that minted them
  (`created_by`). An env entry never carries the value.
- Release 0.3: the legacy read-only MCP token narrowing (no logs since
  v0.1.17) is documented and pinned by test, instead of being described as
  "exact prior behaviour".

Open / recorded from this lane:

- **Queued MCP write response metadata — fixed 2026-12-02.** Fresh
  admissions and idempotent replays both use the `teploy_get_operation`
  view. Responses omit the admitted SSH connection, admission sequence,
  idempotency principal, and actor capability snapshot while retaining
  operation metadata, token attribution, and the replay flag on replays.
- **MCP lock/unlock and env writes are still direct CLI calls**, as the
  dashboard's own are (the A15 residual stands). They are audited now. The
  env path calls the package-level delegate (`cli.EnvSet` / `EnvUnset`),
  not the injected runner, so the `CLIRunner` test seam does not cover it;
  its tests put a script on PATH instead.
- **MCP tokens still have no server or app scope and no expiry** — **Closed
  in Release 2 / lane 2.2** (`feat/token-expiry-scope`): optional `expires_at` /
  `expires_in`, `servers` and `apps` (`server/app`) scope enforced via
  `targetScopeError` and `operationVisibleTo`.
- **A refused token mint is not audited** (nothing changes when validation
  refuses a name or capability); every successful mint and every revoke
  outcome is.

## 2026-11-05 Programme B (siblings, Observe connect, group suggestions) — deferred and recorded residuals

Branch `programme-b-dash` (plan `_internal/DASH_AUTOCONFIG_PLAN_2026-11-03.md`
section 10, items 1, 4 and 7). Built: the siblings fleet scan + probe cache
(`<data>/siblings.json`, capability `siblings-v1`), the Siblings page, nav fill
from confirmed discovery docs only, the Observe connect flow (service token,
instance-confirmed, verified) with per-app telemetry opt-in (plan-first,
fingerprinted approval, redeploy as a durable operation), group suggestions
(`GET /api/group-suggestions`, accepted one at a time through the existing
groups API). Open:

- **The Observe service token is stored in plaintext.** Chose
  `~/.teploy/observe.json` (0600, atomic write) — exactly the existing
  secrets-file pattern for dash's own secrets (`notifications.json` holds SMTP
  passwords and channel tokens the same way). The age-encrypted Dash secrets
  file remains the deferred P2 item recorded under Slice 3; when it lands this
  record moves into it. The token never appears in an API response (only
  sha256[:12]), audit row, log line or stored error (scrubbed).
- **Observe API mismatch worked around: no list-sites read.** The service API
  (`docs/service-tokens.md`, `service_routes.go`) offers only per-site scoped
  reads, so token verification calls `GET /api/v1/service/sites/<random
  id>/alerts/rules`: the guard's own ordering makes 401 = refused and
  403/404 = authenticated, with no side effects. The cost is one "denied"
  audit row on Observe's trail per verification — Observe's designed answer to
  token-shaped calls, but a cheap authenticated whoami/list read would remove
  the noise. Reported to teploy-observe (upstream).
- **`$TEPLOY_VERSION` is written literally** in `OTEL_RESOURCE_ATTRIBUTES`, as
  the programme contract specifies. Observe's SDKs read the attribute
  verbatim today (`sdk/go/env.go` does no `$ref` expansion), so `Release`
  shows the literal until an SDK expands container-env references; the value
  is correct for any consumer that does expand (the container itself has
  `TEPLOY_VERSION` from the CLI). Owes an Observe-side decision; not worked
  around here because inventing a second env format would fork the contract.
- **Re-apply rotates keys.** Observe mints a new telemetry key on every call,
  so a repeated opt-in leaves the previous key as a spare until revoked in
  Observe (the plan text says so). Dash records only the newest key id; it
  does not track the spares.
- **A failed apply is honest but not rolled back.** Env writes that landed
  stand (named in the error), no opt-in record is kept, and a re-run is safe
  (site create is idempotent) — modulo the key-rotation note above.
- **The siblings sweep is inline, not an operation.** `server siblings` is one
  SSH read + docker inspect per server (seconds), so it sweeps like domain
  health (hourly + on-demand) rather than riding the operation queue like the
  five-minute `server audit`. If big fleets prove it slow, wrapping it as an
  operation is mechanical (the audit path shows how).
- **Probing consent is fleet-wide, not per candidate.** One `allow_internal`
  switch covers all probes (an admin act, audited, A13 rule). Per-destination
  consent like monitors' would need a UI per candidate; nothing in the plan
  asked for that granularity.
- **Group suggestions read the warm fleet cache only** (like nav; no SSH is
  triggered). Apps the cache has not seen cannot be suggested, and an app
  serving several registrable domains evidences each — accepting one
  suggestion groups it out of the rest on the next read (deliberate; the
  diff is advisory until accepted). Suggestions carry no persistence: a
  dismissed suggestion reappears next visit (the section is collapsible).
- **`GET /api/observe` and everything under it is administer.credentials** —
  the connect flow pastes and stores a credential and mints keys, so the
  whole surface is admin work like storage connect. The connection view
  itself is non-secret; splitting it out is possible if a viewer-visible
  status is ever wanted.

## 2026-11-05 Slice 4 dash half (Dash Backups, P2) — deferred and recorded residuals

Branch `dash-backups` (plan section 6). Built: fleet status sweep + Backups page,
connect-storage-once, recovery key + decrypt drill, one policy, dash-owned
automatic restore tests, `source:"backup"` incidents, hand-written-job readiness
report, rebuild runbook. Open:

- **CLI gaps, reported upstream (teploy-cli), worked around at this layer only by
  report-only surfaces:**
  - *Dash cannot back itself up through the policy engine* (P2.7): the engine has
    no arbitrary-path targets (only accessories, volumes, adopted containers) and
    always encrypts to the owner key **and** the server's own identity — Dash's
    state must be readable with the owner key ALONE (a rebuild means the old
    machine and its identity are gone). Dash ships the interim manual job + the
    rebuild runbook (`docs/rebuild-dash.md`, unit-checked for the paths it
    names) and the page reports the gap. Needs: path targets in the policy, and
    an owner-only recipient mode.
  - *Hand-written job discovery* (P2.9): no CLI read exposes a server's systemd
    timers / cron.d / scripts as JSON, so Dash cannot list what jobs exist — it
    reports per-database readiness (two consecutive watched good policy backups
    + a green restore test of the right engine) and the known job names from the
    plan as the owner's checklist. Needs: a `server audit`-style read (P5's
    `teploy server audit --json` is the natural home).
  - *Heartbeat append*: `server backup-policy set --heartbeat-stdin` replaces the
    whole list, so Dash leaves a server that already heartbeats elsewhere alone
    with a note rather than clobbering a person's receiver. Needs an append mode.
- **Drill confirmation is trust-based.** Dash holds no private key, so the decrypt
  drill can only check that the pasted JSON is a plausible fetch of the assigned
  object (right key, encrypted, plaintext size fits age's overhead). A person
  could forge that; the aim is that the owner actually ran it once. Accepted.
- **Migration evidence is a lower bound.** "Two consecutive good policy backups"
  counts DISTINCT object keys Dash watched arrive between 30-minute sweeps — two
  runs between sweeps count once, and a fleet adopted mid-stream starts from a
  baseline, not from zero. Conservative by construction; documented in
  `backupfleet.go`.
- **Restore-test window is UTC.** Server clocks disagree; Dash runs on one clock.
  The window hours are configurable with the policy; documented on the page and
  in the README.
- **Live rehearsal of the runbook is out of scope** for this slice (per plan);
  the runbook's paths are unit-checked instead. Rehearse before relying on it.
- **Self-test on the storage probe's lifecycle rule hint.** The `.incoming/`
  lifecycle instructions (B2 fileNamePrefix / aws put-bucket-lifecycle) are
  printed from `backupLifecycleRule` and were not executed against a real bucket
  here; they mirror the CLI README's documented rule.
## 2026-11-05 Slice 6 (cleanup/audit) — deferred and recorded residuals

Branch `dash-cleanup` (plan section 9 Dash half). Built: the cleanup page over
`teploy server audit --json` (fleet overview + per server), audits as durable
operations (one per server), the cached report file `<data>/server-audit.json`
(dash-owned, dismissals included), remedies re-rendered from the operation
allowlist with server-enforced typed confirmations, audited dismissals with
retire-on-cleared semantics, capability `server-audit-v1`, contracts pin rev 19.
Open:

- **Release order.** Resolved: c70a075 bumped both Dockerfiles to bundle
  v0.1.53, matching the gate.
- **No background audit cadence.** Audits run only when asked (button or
  post-remedy offer). A fleet sweep every N minutes was deliberately not built:
  one audit is a multi-minute SSH burst per server, and nothing in the plan
  asked for a timer. A report older than 7 days reads `stale`. Incidents are
  NOT opened from audit findings — they are one operator's snapshot, not an
  alerting signal; revisit if a fleet-wide cadence lands.
- **Upstream (teploy-cli) corpus gap.** The rev-19 fixture produces 13 of the
  schema's 14 finding kinds: its scenario has no server without a Caddy, so
  `caddyfile_without_caddy` never appears, though the MANIFEST sells the
  fixture as "one of each finding". Recorded for the CLI's corpus session; dash
  decodes kinds as plain strings, so no dash change is owed when the fixture
  grows.
- **Remedy allowlist.** Dash runs only remedy command shapes it can rebuild:
  `route remove`, `releases prune --keep N`, `server prune --build-cache
  --dangling` (the full reclaim only — a narrower remedy is refused with the
  CLI command shown), `remove`, `redeploy`. A future remedy command (or a
  future flag on a known one) renders report-only with the argv displayed;
  that is the forward-compat path, not a gap to work around.
- **Dismissals are per finding id, not per principal.** Any principal with
  `execute.mutate` can dismiss or restore; every action is in the audit trail
  with its actor. Per-principal visibility was not asked for.
- **Remedy failures do not open operation incidents.** The new kinds are not
  in `alertedOperationKinds`: they are operator-triggered one-shots whose
  failure is visible in the operation center and on the cleanup page, not an
  app-health signal. Deliberate.
- **Re-audit after a remedy is offered, not queued.** The operator may want to
  bundle several remedies before paying a multi-minute audit again; the offer
  is a button, not an automatic enqueue. If remedies become fleet-wide, a
  debounced auto re-audit is the natural next slice.
- **Harvest reads the operation journal.** The report is decoded from the
  finished operation's retained stdout events; if retention ever dropped them
  before the finish hook ran, the failure is honest (`last_error` names it and
  the previous report stays) — not silent.

## 2026-11-05 Slice 5 (domain health) — deferred and recorded residuals

Branch `slice5-domain-health` (plan `_internal/DASH_AUTOCONFIG_PLAN_2026-11-03.md`
section 8). Built: cert expiry on monitor checks, Domains page + `GET /api/domains`,
15-minute `domains check` sweep (`<data>/domain-health.json`), `source:"domain"`
incidents, host-ingress fleet monitor rule. Open:

- **Release order.** Needs a CLI release advertising `domains-check-v1`. Gate value:
  capability token `domains-check-v1`, named in messages as v0.1.51
  (`domainsMinCLI`; v0.1.50 advertises no such token, so it reads unsupported). The
  Dockerfiles still bundle v0.1.50: bump `TEPLOY_VERSION` after the release. The
  check runs from this host over SSH, so no per-server CLI version is involved.
- **Second-incident rule is one way.** The DNS and obtain rules and an expired
  certificate do not open while any monitor for the host has an open incident. The
  reverse is not suppressed: a domain rule open first, then the monitor going down,
  gives two incidents. Accepted: it needs DNS to break and HTTP to keep working for
  at least 30 minutes. An expiring (not expired) certificate always alerts.
- **Retirement is per server.** A rule retires only when every server that evidenced
  it reads `ok` this sweep. A record for a server no longer in the fleet has no say.
  After a restart the evidence is the incident's own server field, so a rule held
  but not open loses that scope (it can reopen as held; harmless).
- **Unfronted host-ingress monitors stay.** Per review, `fronted` cannot be proven
  absent, so plan P4's "retire the ones that no longer qualify" does not apply: a
  host-ingress monitor only retires when no app serves the domain any more.
- **Debounce streaks are not restored on restart** (open incidents are). A DNS
  failure across a restart takes one more sweep to open. Monitors restore theirs
  from check history; domain rules keep one snapshot, not a history.
- **Stale route evidence** comes from the CLI's Caddyfile view only. Cloudflare
  tunnel config is plan v2; a tunnelled host-ingress domain counts as fronted through
  its proxied DNS answer.
- **Hand-written blocks alert** like any other domain (DNS, obtain) once adopted.
  Silence them by rule id or retire the block.
- **`started_at` on a domain incident** is the first failing check Dash saw, per the
  event contract, except on adoption, where it is when the failure began. The
  message always says how long.
- **Nucleus backend.** `cert_not_after` is an additive column on `checks`, the
  established pattern; not exercised against a live Nucleus in this slice.
- **Receivers.** Ship and Akiroo accept `source:"domain"`. Akiroo's room card reads
  "<name> is down" and emits `monitor.down`/`monitor.up` automation events for every
  source, including a warning-level expiring certificate; an app-less domain gets a
  room per rule name. Ship's service for an app-less domain is the rule name, with no
  project to link. Both are wording/routing, not lost events; owed in those repos.

## 2026-11-03 Slice 3 (Alerts v2) — deferred and recorded residuals

Branch `slice3-alerts-v2` (plan `_internal/DASH_AUTOCONFIG_PLAN_2026-11-03.md`
P3 Dash items 1-10). Built: incident policy, holds + silences, Event v2,
channel list + senders, test-send, public URL, first-enable summary,
channel health, self-heartbeat, push monitors, status-page incidents,
operation-failure incidents. Open:

- **Secrets encryption (plan principle 7) deferred.** Channel secrets, ntfy
  tokens, SMTP passwords and heartbeat ping URLs stay in plaintext
  `~/.teploy/notifications.json`, mode 0600 (as before). The age-encrypted
  Dash secrets file is its own change.
- **CLI `internal/notify` emoji tags (plan P3 item 10) not touched** — it is
  teploy-cli's code; owed there.
- **Release order (plan 2.4).** Dash now emits `source` `operation`,
  `heartbeat` and `audit` and the v2 kinds. Akiroo (dedupe on incident id)
  and Ship intake must be live before this ships to a Dash whose channels
  point at them.
- **Backup source** (plan P3.1 "same kinds for backups") does not exist in Dash
  yet (Slice 4); it should feed `internal/incident` with its own rules. Domains
  landed in Slice 5.
- **Hold freshness.** Maintenance and deploy-lock flags come from the fleet
  cache (page loads + the 5-minute fleet sweep), so a flag flip can take up
  to one sweep to hold or release. Operation holds are live.
- **Review fixes (same branch).** Credential URLs redacted from delivery
  and heartbeat errors (at the sender and when served); `push_token` hidden
  from non-editors (`GET /api/monitors/{id}/push-url`, execute.mutate); the
  first start adopts existing outages into one summary; held rules open on
  a 1-minute release pass; channel delete, restore-test disable and orphans
  at startup retire their incidents; push limiter counts only unknown-token
  misses per address; alerts are enqueued under the tracker lock and a
  pending open is superseded by its recovery; maintenance hold capped at
  24h; corrupt incidents/silences/audit files are set aside; channel and
  heartbeat URLs use the monitor network guard.
- **Restore-test retire race.** A restore run finishing after its test was
  deleted is dropped by the store CAS (SaveRestoreTestResult applied=false),
  so it cannot recreate the incident; a run finishing after a DISABLE
  (test still stored) can reopen it until the next sweep of orphans at
  restart. Low impact; not fixed.
- **Monitor fields in Nucleus.** The new monitor fields (server,
  fail_after, recover_after, repeat_every, grace, push_token) were added as
  additive columns on the existing `monitors` table, the established
  app/reachable pattern — no new table. Every NEW record type (incidents,
  silences, audit) is file-store only.
- **Audit trail scope.** `audit.jsonl` records Alerts v2 actions only
  (channels, tests, heartbeats, silences, settings); there is no UI viewer
  yet (`GET /api/audit`). Older actions (users, tokens, servers) are not
  audited there.
- **Heartbeat results are in memory.** The last ping per receiver resets on
  restart ("not yet" until the next round, at most one interval).
- **Channel health window.** Health counts come from the retained outbox
  records (newest 250), not an all-time counter.
- **Operation incidents choice.** One-shot failures map to a rule per
  operation kind on an app: open on failure, recover on the next success of
  the same kind, otherwise auto-close after 24h with reason `retired`
  (not `""`: nothing proved the app healthy). Interrupted/canceled
  operations do not alert.

## 2026-10-20 manifest store + D04 deploy pipeline removed

**Removed 2026-10-20, superseded by server-authority P3** (branch
`chore/remove-manifests`). The dash-side manifest store, the
webhook-to-manifest deploy pipeline (D04 slices: manifest binding,
lifecycle watermarks, dash-host checkout, path filters), PR previews and
the git/dash-managed authority surfaces are deleted — app settings live on
the app's server. All open or deferred audit items that assumed the
manifest store or the D04 admission pipeline are **superseded** by this
removal; in particular the items below are history, not work:

- the 2026-09-23 "D04 first slice" section and its "Remaining D04 scope"
  list (builds-from-git via dash checkout, PR preview lifecycle, monorepo
  path filters, dash-webhook vs CLI-autodeploy convergence as dash-side
  admission);
- the 2026-10-07 "historical D04 source journeys" section (immutable
  checkout, preview ownership registry, source-deletion fences);
- manifest-surface findings that name the removed store/API/authority UI
  (A17/A18/A28/R28/R29, the manifest_apply receipt-coverage rows and the
  manifest revision-lease discussion) — nothing remains to harden.

What still exists and still owns its findings: the source registry
(identity, credentials, webhook secrets, per-forge signatures), the
delivery ledger and push-head verification. A verified push for a
repository an app builds from now wakes that app's server-side admitter
(`trigger poll --now --hint`, branch `feat/d4-dash-git-sources`, D4):
dash re-verifies its repo→app routing hints against the app's config,
answers the forge immediately and records the poll result in the ledger;
it never decides what deploys. Verified pushes with no connected app are
still recorded as ignored ("no app is connected to this repository yet").

### Deferred (redesign): PR previews

Deferred 2026-10-20 with the removal. Any later preview redesign must
carry, at minimum: a GitHub App installation check; base/head repository
scoping (same-repository base and head); fork refusal; and `updated_at`
ordering of lifecycle deliveries.


## useteploy__teploy-dash-04 - P2 - FIXED 2026-09-18 (commit bb519ce)

**Bound operation retention and reduce global-lock persistence work**

- Kind: Improvement
- Evidence: Every emitted event rewrites the retained event list through atomicWrite, including file and directory sync, while the manager-wide mutex is held. Operations and their event lists are loaded into memory at startup; only events per operation have a count bound.
- 2026-09-17 update: still deferred; A26's immediate safety patch (16 KiB
  event-payload bound, corrupt-history isolation) landed but the journal /
  retention / batching redesign remains open here.
- 2026-09-18: FIXED. Events persist to a per-operation append-only JSONL
  journal (one append(2) per event, no per-event fsync or rewrite; the
  operation record remains the commit point, A25). Retention is bounded and
  configurable: per-op journal byte cap with compaction to the retained
  suffix (TEPLOY_DASH_OPERATION_JOURNAL_BYTES, default 4 MiB), terminal
  history age applied at startup (TEPLOY_DASH_OPERATION_HISTORY_DAYS,
  default 30d), and a total operation-count bound removing oldest terminal
  records first (TEPLOY_DASH_MAX_OPERATIONS, default 5000; live operations
  never removed). Replay is gap-aware: sequence holes, torn/corrupt journal
  tails (truncated at the damage offset so the journal never grows behind a
  dead line), and retention truncation are surfaced as explicit gap events,
  keeping A26's 16 KiB bound and corrupt-history isolation. The in-memory
  event window stays bounded to maxEvents; older sequences are served from
  the journal on disk via EventsAfter/Subscribe. Same-target admission now
  executes in durable FIFO order (per-target runner queue, AdmissionSeq on
  the record) — the A12/A27 core; admission budgets and idempotency
  namespacing remain deferred below.

## 2026-09-17 source-code audit (pass 6)

Register for the audit pinned at reviewed commit
`46902d162643dac09d84d1ced9973820ec7eb535` (51 findings, A01-A51). Fixes
landed in commits fba6510, 26c2cde, a9df8f0, b180687, 0c29c95, c71cf97,
3707067, ec8e80d, 792a972, 1345e4e.

### Fixed (31)

- A01 - blank-username env-password override: authenticate canonicalizes the
  blank username to the env user BEFORE the stored-account lookup; a stored
  account shadowing the env name always wins (password AND role).
- A03 - setup race / unsafe password-reset creation: setup check + create run
  under setupMu with one canonical (trimmed) username; setPassword errors on
  unknown users; env-bootstrap migration is its own verified path.
- A04 - credential fallback on read failure: legacy auth.json migration only
  when users.json is genuinely absent; corrupt/unreadable store sets
  gate.initErr and the gate serves 503s (except /api/health) instead of
  falling back or opening setup.
- A05 - login/logout/setup CSRF: same-origin check applied to the
  unauthenticated mutation routes.
- A06 - post-login redirects: sanitizeNext (Go) and safeNext (login.html)
  reject backslash/control-character targets that browsers normalize to
  external origins.
- A08 - OIDC email trust: allowlists require a verified email claim
  (email_verified=true).
- A11 - monitor transport race: both policy transports built eagerly at init,
  map never mutated; CGNAT 100.64.0.0/10 + multicast added to the default
  block set.
- A13 - allow_internal escalation: changing allow_internal in either
  direction through POST /api/monitors requires an admin session (editors
  can still edit non-internal monitors).
- A14 - monitor input bounds: interval 5s-24h, timeout 1s-60s within
  interval, expected status 0/100-599, method normalized upper, tcp/ping
  require host:port; UI relabels ping as TCP reachability.
- A15 - restore-result upsert: Store.SaveRestoreTestResult persists only
  result fields; edits during a run survive, deleted tests are not
  resurrected; interval_hours bounded 1-8760.
- A16 - restore alias resolution: server alias resolved to the configured
  host before --host (SetHostResolver); ticker conversion overflow-capped.
- A17 - SSH trust store fails closed: malformed/unreadable known_hosts is an
  error, never accept-new; TOFU only while the file is genuinely absent;
  unknown keys accepted only when the trust record durably persists.
- A18 - SSH agent leak + IPv6: agent socket closed after the handshake; bare
  IPv6 literals no longer misdetected as host:port.
- A19 - MCP mutation bypass: deploy/rollback/container-lifecycle enqueue the
  same validated operations the UI uses and return the operation record;
  deprecated direct-SSH lifecycle functions deleted; every server-scoped
  tool resolves a registered server first (aliases no longer passed as
  literal --host values).
- A20 - MCP token revocation: Delete persists the candidate before
  publishing (failed save no longer diverges from disk); LastUsed telemetry
  flushed at most once a minute instead of a file rewrite per request.
- A21 (part) - MCP transport/args: cross-origin browser requests rejected
  per the Streamable HTTP spec; fractional/out-of-range integer args
  rejected; deploy/rollback descriptions no longer promise completion.
- A22 (part) - RunStream: pipe readers finish BEFORE cmd.Wait (os/exec
  contract), scanner errors fail the command, WaitDelay bounds post-cancel
  drain.
- A25 - rejected enqueue executes after restart: initial event file written
  first, the queued record is the commit point; nothing published or
  executed until the record persists.
- A26 (part) - event size: payloads sanitized to UTF-8 and bounded to 16 KiB
  at ingestion (escaping can expand ~6x past the 1 MiB reader limit); a
  corrupt history for one operation no longer disables the service.
- A29 - discarded strict-decode errors: every unchecked strictDecode call
  site (env set, remove, deploy, server add, registry login) plus the
  operations POST now reject malformed input before side effects.
- A30 (part) - CLI failure becomes success: server/template/registry list
  reads return 502 on CLI failure instead of empty success; RunJSON errors
  on non-JSON output (the registry-login exit-code claim was already
  covered by RunWithStdin's checkExit — false positive at this snapshot).
- A31 - destructive history cleanup: every scan/decode/write/sync/close
  error aborts that file's rewrite and preserves the original; corrupt
  records kept, not dropped; temp files cleaned on failure.
- A32 - config store integrity: monitors/restore-tests/notifications/
  homepage/groups written via same-directory temp+rename; MkdirAll and
  remove errors surfaced (absent = documented idempotent success);
  NewFileStore records InitErr and main refuses to start.
- A33 - Nucleus SQL: COALESCE on empty-set aggregates, avg scaled before
  Duration conversion, monitor+checks delete in one transaction.
- A34 - notification round-trip: patch DTO with pointer secrets (absent =
  preserve, present = replace/clear); GET adds webhook_secret_set; UI posts
  only editable fields with separate secret drafts.
- A36 (part) - server rename: destination collision rejected with 409
  (ServerAdd is an upsert and silently overwrote the destination).
- A38 - false-healthy status page: per-monitor freshness window
  (2*interval+timeout), stale/no-evidence reads unknown, all-unknown/empty
  never aggregates to operational; fetch failures show a visible banner.
- A41 - browser API helpers: one requestJSON parser (status checked, 204,
  non-JSON success rejected, text errors surfaced, unauthorized event).
- A42 (part) - editor deploy forms: target lists read viewer-readable
  /api/servers instead of admin-only /api/config/servers.
- A43 - template install honesty: queued operation followed to the operation
  center; try/finally busy flags; secret vars dropped after admission;
  group-assignment failures surfaced.
- A44 (part) - monitor edit state: explicit openCreate/closeDialog (Edit ->
  Cancel -> Add cannot overwrite the edited monitor); edit preserves the
  enabled flag.
- A45 - shortcut edit data loss: candidate persisted before publishing;
  original record spread (pinned/hidden/icon metadata kept); failed save
  keeps the editor open; failed delete reverts.
- A46 - KV reveal caching: listing refresh invalidates revealed values;
  reveal/list responses generation+scope guarded.
- A47 (part) - routing: malformed percent-escapes no longer throw;
  path-derived params authoritative over conflicting query params.
- A48 (part) - operation center: list polls while the page is visible
  regardless of contents; log viewer bounded; retry hidden for
  secret-bearing operations; SSE errors re-fetch authoritative status.

### False positive (1)

- A30 (registry-login exit status): cli.RunWithStdin already applied
  checkExit, so a non-zero exit never reached the success path. The rest of
  A30 was real and is fixed above.

### Upstream (teploy-cli) — recorded for the parallel CLI audit session

- UPSTREAM-1 (from A23) - secrets in argv: `env set` values, template
  `--var` values, and KV values travel in the teploy argv, visible in the
  host process list. Dash cannot fix this alone; it needs a CLI stdin (or
  private-descriptor) secret-input contract with capability detection. Dash
  redacts known values from logs/events and passes the registry password via
  stdin already, but argv exposure and multiline-chunk redaction gaps remain
  until the CLI changes. Do not send a made-up flag to the current CLI.
- UPSTREAM-2 (from A36) - atomic server rename/update: dash's rename is
  remove+add (the CLI has no edit command), which cannot preserve
  tags/vpn_ip and is non-atomic across the two processes. Needs a
  `teploy server update/rename` (or a documented shared-config transaction)
  in the CLI; dash now rejects destination collisions and restores on
  failure, but the metadata loss on rename remains CLI-owned.

### Deferred (design/architecture, with rationale)

- A02 - FIXED 2026-09-18 (commit 478337e; admin UI in the residual cluster
  session): the epoch-based issuance/revocation redesign landed. Every
  session carries its principal key + AuthEpoch; issuance captures the
  epoch inside the same locked critical section that verified credentials
  (local) or persisted the principal row (OIDC), and validation re-checks
  the epoch unconditionally on every request — issue -> revoke -> old token
  rejected is gate-tested for both identity kinds, plus an explicit
  concurrent login/revoke/request race test under -race. Admin revoke
  operations: POST /api/users/{u}/revoke-sessions and POST /api/sso/revoke;
  both now have UI surfaces (Settings > Users "Revoke sessions", and
  Settings > SSO listing principals with last sign-in).
- A08 - FIXED 2026-09-18 (commit 478337e, residual): OIDC identity is the
  issuer-namespaced subject oidc:<sha256(issuer)[:16]>:<sub>, persisted as
  a principal row in users.json (additive; pre-principal installs load an
  empty set and their in-memory sessions die at restart as before).
  Display-name claims are attribution only; role stays IdP-authoritative
  and is read live by active sessions (re-sign-in preserves the epoch, so
  one device's sign-in does not retire another's session). A missing
  principal row is a dead session — the observe-040 semantics.
- A09 (residual) - canonical callback origin: a configured redirect URL is
  supported (TEPLOY_DASH_OIDC_REDIRECT_URL); deriving from the Host header
  remains the default. Bounded discovery landed.
- A10 (residual) - FIXED 2026-09-23 (X03 first slice, see the X03 section
  below): the approved role matrix + migration landed — capability tokens
  with presets, viewer value reads removed for NEW accounts, and the
  legacy profile preserving existing accounts until the explicit
  narrowing click. Shortcut URL/color validation remains open (minor).
  Baseline security headers landed earlier.
- A12 - CORE LANDED 2026-09-18 (commit bb519ce); REMAINDER LANDED in the
  residual cluster session: admission budgets bound non-terminal operations
  per target (server+app — the FIFO-runner granularity;
  TEPLOY_DASH_MAX_QUEUED_PER_TARGET, default 50; excess enqueues rejected
  with 429, idempotent replays of queued work still pass). Still deferred:
  per-PRINCIPAL budget carving (needs the role/policy matrix) and the
  monitor outbox scheduler restructure; the generation fence (pass 4/5)
  covers the common interleavings.
- A19 (residual) - FIXED 2026-11-30 (branch `feat/mcp-ops-audit`): the MCP
  writes that queue an operation take an optional `idempotency_key`, handed
  to the operation service's own mechanism in the token's namespace
  (`mcp:mcp-token/<id>`); no key keeps the old behaviour. See the
  2026-11-30 section at the top.
- A21 (residual) - strict per-tool DTO decoding and full JSON-RPC envelope
  validation: the hand-rolled transport is deliberately minimal; full
  conformance testing belongs with A24's transport decision.
- A22 (residual) - unified bounded runner (I05) for regular/stdin/streaming
  CLI calls: the ordering/cancellation defects are fixed; unifying buffers
  and process-group handling across all helpers is a refactor with no
  measured need.
- A23 - upstream, see UPSTREAM-1.
- A24 - FIXED in the residual cluster session (2026-09-18): log streaming
  is SSE-only at /api/logs/{server}/{app} (same-origin enforced,
  unauthenticated requests get the JSON 401); the hand-written RFC 6455
  transport (ws.go, wsLineWriter, the /ws/ prefix and its gate
  special-cases) is deleted. The SSE fallback path WAS the surviving
  transport, so the WS branch was pure dead risk.
- A26 (residual) - FIXED 2026-09-18 via useteploy__teploy-dash-04 (commit
  bb519ce): journal persistence, byte+age retention, and replay-gap events
  landed; persistence-degraded readiness landed with the A39/A47 work in
  the residual cluster session.
- A27 - CORE LANDED 2026-09-18 (commit bb519ce): FIFO admission ordering
  (see A12). REMAINDER LANDED in the residual cluster session: operations
  carry an Actor {kind: local|sso|mcp, subject, label} recording which
  principal admitted them (sessions project from the request; MCP tokens
  ride the tool context; retries attribute to the retrying principal with
  RetryOf lineage; nil on pre-existing records). Still deferred:
  alias-fingerprint admission checks (API + schema change needing client
  coordination).
- A28 - manifest revision leases + validation work budget: cross-service
  (manifest store + operation admission) design.
- A30 (residual) - unknown /api/* routes 404 vs SPA fallback;
  writeRawJSON re-encodes through interface{} (large-integer precision).
- A32 (residual) - 0700/0600 permission tightening for store dirs/files:
  changing modes on existing installs needs a migration note and CLI
  coordination (the CLI reads some of these paths).
- A35 - groups/projects concurrency + AppRef identity: LANDED 2026-09-23
  (X02 S4, `061c312`+`fbb0bb1`): servers.yml carries CLI-minted stable ids
  (srv-<16hex>, preserved by rename/update, legacy entries id-less);
  fleet/preflight envelope ids prefer the recorded id with the name-hash
  fallback; AdmittedServer reconciles renames by id (verified rename
  retargets the command, same-name-different-id and vanished-id refuse);
  groups.json gained server-scoped app refs (`server_apps`, explicit
  binding, ambiguous bare-name removal refuses 409 naming the servers;
  legacy apps list preserved verbatim). Cross-process locking of
  groups.json remains deferred (unchanged from the R11 note).
- A37 - fleet observation envelope (stale/partial/errors): protocol + UI
  redesign; the fleet cache already preserves last-known state and logs
  per-server failures. FIRST SLICE LANDED 2026-09-21 (see the D01 section
  below): /api/fleet per-server envelopes with bounded concurrency and
  per-server timeout; remaining scope recorded there (readiness-vs-running
  separation, backoff, UI depth, R40 inventory envelopes).
- A39 (residual) - FIXED in the residual cluster session (2026-09-18):
  readiness vs liveness separation landed (/healthz cheap liveness;
  /readyz readiness — store reachable via Ping on both backends, operation
  persistence degradation reported per channel with journal-dir probe;
  ready/degraded stay 200, unavailable is 503), and the last unjoined
  background work is joined (operation target runners drain bounded, then
  force-cancel with an explicit shutdown attribution and a fixed persist
  grace, wired between HTTP shutdown and store close). Component health
  covers store + operation persistence; monitor/restore runner joins had
  already landed (pass-7 A46).
- A40 - durable bounded alert outbox + SMTP TLS/auth policy: reliability
  subsystem; current delivery is best-effort by design.
- A42 (residual) - explicit auth-mode/capability view (/api/auth/me
  semantics under --no-auth): needs a small API addition plus UI wiring.
- A44 (residual) - server-generated monitor/test IDs: removes the
  crypto.randomUUID secure-context requirement; needs POST-create/PUT-update
  route semantics plus frontend coordination.
- A47 (residual) - router replace() for renames and uniform component
  lifetime patterns (AbortController, route-generation guards): frontend
  refactor.
- A49 - PARTIALLY FIXED in the residual cluster session (2026-09-18):
  mechanical basics landed — explicit label/for association across the
  main flows (deploy forms, server settings, monitor + restore dialogs,
  user/token forms), aria-labels on standalone controls, dialog focus
  traps (role=dialog/aria-modal, initial focus, Tab wrap, Escape) on both
  modals, skip link, aria-current nav, live regions on toasts and
  login/setup errors; visible :focus outlines were already present.
  REMAINS DEFERRED: a real-browser pass (keyboard walkthrough, screen
  reader, contrast audit) — the landed work is verified statically
  (label/id resolution checked mechanically), not interactively.
- A50 (residual) - browser-contract tests, reviewed toolchain pin (1.24 is
  past end of support; latest supported series at audit date is 1.27.x),
  action/image digest pinning. Race tests, gofmt gate, module consistency,
  release-depends-on-CI, and (2026-11-14) a `govulncheck ./...` CI step
  landed.
- A51 (residual) - version metadata build args in the source Dockerfile,
  image smoke test. Named-volume/persistence docs, loopback bind, TLS
  guidance, and state-format wording corrected.

## Resolution log

- 2026-09-12: teploy-dash-02, -05, -06, -07, -08 FIXED; -03 PARTIALLY FIXED
  (loud terminal-persist logging) with the pending-persistence design
  DEFERRED; -04 DEFERRED (design) — see the open item above.
- 2026-09-17 (pass 6, audit at 46902d1): 31 findings fixed (5 partially,
  residuals recorded above), 1 false positive (A30 registry-login exit), 2
  upstream items recorded for teploy-cli (A23, A36), remainder deferred
  with rationale. Gates at the closing commit: `go vet ./...` clean;
  `go test ./...` all packages ok; `go test -race -count=1 ./...` all
  packages ok (one unreproduced timing flake in internal/server observed on
  a single loaded run, clean on 5 consecutive re-runs); `make build` ok;
  CI now enforces race + gofmt + tidy gates. No push performed.

## 2026-09-17 round-2 source-code audit (pass 7)

Register for the independent round-2 audit pinned at reviewed commit
`1633875ea4cb85db58cbb9653eb9eb0fdeaa622d` (64 findings, A01-A64; finding
IDs below are that report's, NOT pass 6's — the two series overlap in
numbering but not in content). The report itself is register-only (not
copied into this repository).

Context at remediation time: the two items dash had reported upstream were
FIXED in teploy-cli — UPSTREAM-1 became the stdin secret contract
(`env set KEY --stdin`, `kv set KEY --stdin`, `template install
--var-stdin`) and UPSTREAM-2 became atomic `server rename` / `server
update` with typed ErrServerExists / ErrServerNotFound. Where the report
called for it, dash ADOPTED both (see A11 and A38 below); adoption on the
dash side was ours to do.

### Fixed in this pass (44)

- A01 - stored users can change their own passwords: handleChangePassword
  dispatches to the CAS reset instead of the env-migration helper.
- A02 - env bootstrap is materialized into a stored admin account once at
  startup; the implicit env-password authentication branch is deleted, so
  deleting the account removes the identity instead of re-enabling a
  retired bootstrap password (survives restart).
- A03 - per-account AuthEpoch assigned from a persisted monotonic counter
  (advanced across deletion); sessions embed the epoch captured by
  authenticate's locked read and are revalidated with live role on every
  request; self password changes compare-and-swap (409 on conflict).
- A05 - /api/auth/me registered in every mode; --no-auth answers an
  explicit {mode:"disabled", full-capability} envelope; frontend consumers
  updated.
- A07 - bounded route-safe username grammar for new accounts; unknown
  roles rejected at the create/update boundary; duplicate group/project
  rename destinations answer 409.
- A08 - recovery never auto-replays persisted queued records (post-rename
  dir-sync uncertainty made an errored enqueue's record visible); queued
  and running records surface as interrupted for explicit retry.
- A09 - Cancel persists a cancel_requested record before acknowledging;
  recovery resolves it as canceled; setRunning refuses to start one.
- A10 - redactedRequest preserves empty template variable values.
- A11 (UPSTREAM-1 adoption + ours) - env set / kv set / template vars move
  onto the CLI's stdin contract with one-time capability probes and legacy
  fallback; RunStream/RunContext/RunWithStdin/checkExit errors never embed
  the argv; line redaction covers multiline secret components.
- A14 - operation records persist the admitted host/user snapshot;
  execution re-resolves and fails ops whose alias was repointed or removed.
- A18 - manifest inspection bounded by depth (64) and node-count (10k)
  budgets (aliases were already cycle-checked).
- A20 - API minimum monitor interval matches the runner's 10s floor; HTTP
  monitor targets structurally validated at the boundary.
- A21 - history cleanup copies retained records as original bytes and
  aborts on malformed lines (the old corrupt branch re-encoded a zero-value
  record over the evidence).
- A24 - restore-test upserts take a config-only DTO rejecting result
  fields; SaveRestoreTestResult (both backends) applies a result only when
  the stored target identity matches the run's; toggle posts config-only.
- A25 (part) - per-test single-flight claim for manual + scheduled runs;
  restarted schedules derive their first fire from the persisted last-run
  time (overdue runs fire promptly, fresh ones wait the true remainder).
- A26 - transport failures are failed verifications even against a lying
  ok:true stdout (the adapter separates the CLI's documented nonzero-exit
  verdict semantics from transport errors); failure branches clear stale
  metric fields; unpersisted results send no alert.
- A27 - RunContext/RunWithStdin share one bounded, context-aware primitive
  (4 MiB/1 MiB capture budgets that kill the child and surface the overflow
  cause, process-group cleanup, WaitDelay).
- A28 - a scanner failure terminates the child process group immediately
  and is returned as the primary error.
- A30 - TOFU enrollment under a process mutex with the trust file re-read
  inside it; every parse/verify error fatal; only a genuinely unknown host
  (empty Want) enrolls; append/sync/close errors joined.
- A34 (part) - resolveServers returns an error; failed discovery no longer
  selects the local-state path or serves an empty fleet as success.
- A35 - writeRawJSON forwards exact validated bytes (no interface{}
  round-trip corrupting integers above 2^53).
- A36 (part) - unmatched /api/ routes return a JSON 404; the SPA fallback
  serves GET/HEAD only.
- A38 (UPSTREAM-2 adoption + ours) - server edit uses the CLI's atomic
  `server rename`/`server update`; typed errors map to 409/404; the
  remove+add emulation and its unreliable rollback are deleted.
- A40 - the shared homepage list is validated before replace (bounded
  count, unique route-safe IDs, absolute credential-free HTTP(S) URLs,
  #RRGGBB colors, bounded name/description/icon).
- A41 (part) - tools/call validates raw arguments against the advertised
  top-level schema (unknown fields and nulls rejected before any effect).
- A42 (part) - MCP-Protocol-Version header validated; request IDs follow
  the string/number contract with null answered -32600.
- A45 - SMTP requires STARTTLS unless smtp_allow_insecure is set; auth
  configured without server AUTH fails loudly; net.JoinHostPort.
- A46 (part) - monitor and restore runners join in-flight work (bounded,
  loud on stragglers) before shutdown closes the store.
- A47 (part) - the Nucleus-fallback file store gets the same InitErr
  startup check as the direct path.
- A48 - exclusive flock on <dataDir>/.instance.lock refuses a second
  dashboard instance over the same data directory (unix).
- A49 - the app detail page pins an immutable resource snapshot, watches
  route identity, and reads every path/action (incl. remove confirmation)
  from the snapshot.
- A50 - pollers/listeners install only if the component survived its
  initial load; late responses from superseded resources don't write.
- A52 - Links editor commits candidates; failed saves keep draft and
  committed list; toggles/removals roll back.
- A53 - the operation stream interprets status events from the event data
  and closes after an explicit replay-complete marker (added server-side);
  replaced-stream guards.
- A54 - KV reveal state uses own-property checks; accessory changes reset
  the scope; TTLs validated as nonnegative integers.
- A56 - notification secrets get keep/replace/clear controls.
- A57 - resource IDs from crypto.getRandomValues (insecure-context safe);
  restore dialog no longer references undefined editingId state.
- A59 - CI, release, and source Dockerfile build on Go 1.27.4.
- A61 - installer downloads archive + checksums from the same resolved
  tag, requires exactly one matching row, verifies before extraction,
  bounded curl timeouts/retries.
- A62 - absolute-charset prefix validation; destination dir created; the
  unit's ExecStart uses the real prefix and binds loopback by default;
  credentials written privately (umask 077 + install 0600); rotation
  guidance matches the materialized-account behavior.
- A63 - --no-auth refuses non-loopback binds without the explicit
  TEPLOY_DASH_UNSAFE_NO_AUTH=1 override.
- A64 - source Dockerfile accepts VERSION/VCS_REF/BUILD_DATE build args
  and injects them via ldflags.
- A06 (part) - setup decodes its body before taking setupMu and gets the
  same-origin check; the per-IP lockout applies only to unauthenticated
  traffic. A04 (part) - the OIDC exchange/verify phase has a dedicated
  15s deadline. A22 (part) - undecodable store entries are logged as
  skipped rather than silently dropped.

### False positives / already-correct (2)

- A15's lock/unlock MCP claim (partial): teploy_lock/teploy_unlock already
  route through the same validated builders the lifecycle tools use; the
  report's own minimum (reusing operation kinds) is satisfied for the MCP
  surface. The remaining direct-CLI env/kv/lock paths are deferred below.
- A28's WaitDelay note re RunStream: pass 6 landed WaitDelay + readers-
  before-Wait; the genuinely new part (scan-failure cancellation) is fixed
  above.

### Deferred (round-2 items, with rationale; folded into the open list)

- A04 (residual) - FIXED 2026-09-18 (commit 478337e): OIDC identity is now
  issuer+sub (see pass-6 A08 above). Canonical callback URL validation
  remains with the A09/A06 origin-config work.
- A06 (residual) - configured-public-origin comparisons and login-admission
  budgeting (bcrypt concurrency cap): needs an origin config surface and
  load measurements; the lockout/NAT and setup gaps are fixed.
- A12 - CORE LANDED 2026-09-18 (commit bb519ce): durable FIFO admission
  sequence + per-target ordered execution (same as pass-6 A12/A27).
  Admission budgets LANDED in the residual cluster session (per-target,
  TEPLOY_DASH_MAX_QUEUED_PER_TARGET). Idempotency-key namespacing per
  principal LANDED 2026-09-22 (second D02 slice, see below); still deferred:
  per-PRINCIPAL budget carving (needs the role/policy matrix).
- A13 - actor-attribution fields LANDED in the residual cluster session
  (see pass-6 A27). Idempotency keys namespaced per principal LANDED
  2026-09-22 (see the D02 section below); wiring a key through the MCP
  surface LANDED 2026-11-30 (branch `feat/mcp-ops-audit`: the optional
  `idempotency_key` on the queued MCP writes).
- A15 (residual) - routing env/kv/lock mutations through the operation
  queue and unifying template-vs-app lock targets: single-mutation-boundary
  redesign; the env/kv direct paths are single SSH round trips with typed
  errors today, and the queue conversion changes the frontend contract.
- A16 - FIXED 2026-09-18 via useteploy__teploy-dash-04 (commit bb519ce):
  journal persistence, retention, and gap negotiation landed.
- A17 - manifest revision leases vs admitted operations: with no
  auto-replay (A08) the crash case is closed; the live delete-while-queued
  case fails visibly at execution. Lease coordination remains design work
  (same as pass-6 A28).
- A19 - conditional (revision-guarded) check commits in both stores:
  store-schema change; the generation fence covers the common
  interleavings (same as pass-6 A12).
- A22 (residual) - partial-error envelopes for list reads, bounded
  recent-history index for status aggregation, sub-ms precision
  normalization across backends: API-contract redesign.
- A23 - configuration-persist and runner-reconcile as one ordered
  transition: per-resource coordinator redesign.
- A25 (residual) - persisting next_due_at as durable state (vs deriving
  from LastRunAt as landed): store-schema addition.
- A29 (residual) - bounded Client.Run output and agent-signing deadlines:
  the SSH read paths that matter (fleet/logs) are bounded elsewhere;
  remaining hardening rides the A22/A31 envelope work.
- A31 - remote-read observation envelope, exact container identity,
  stderr surfacing: protocol redesign across remote/machine.
- A32/A33 - FIXED in the residual cluster session (2026-09-18): SSE-only
  log streaming, hand-written WebSocket deleted (same resolution as pass-6
  A24 above).
- A37 - groups optimistic concurrency + composite app identity: the
  groups.json schema is shared with the CLI; coordinated migration
  (same as pass-6 A35).
- A39 - store file/dir permission migration (0700/0600): needs a migration
  note and CLI coordination (same as pass-6 A32 residual).
- A43 (Advisory) - FIXED 2026-09-23 (X03 first slice, see below): the
  explicit secret/scope/lifetime role matrix landed (capability tokens,
  presets, legacy migration, MCP token capability sets). Token
  expiry/lifetimes remain open (machine-credential policy, D06-adjacent).
- A44 - durable bounded alert outbox with retries: reliability subsystem
  (same as pass-6 A40).
- A47 (residual) - FIXED in the residual cluster session (2026-09-18):
  readiness vs liveness endpoints and degraded-persistence reporting
  landed (same resolution as pass-6 A39 above).
- A51 - frontend load/empty/partial/stale state model: UI-state redesign;
  the loaders with user-facing impact (fleet, links, notifications, detail
  identity) got targeted honesty fixes in this pass.
- A55 - monitor selection as a canonical URL route: frontend routing
  refactor (same as pass-6 A47 residual).
- A58 - PARTIALLY FIXED in the residual cluster session (2026-09-18):
  mechanical basics landed, real-browser verification remains deferred
  (same resolution as pass-6 A49 above).
- A60 - browser/installer/CLI-contract CI, action/image digest pinning:
  same as pass-6 A50 residual.

### Round-2 gates

`go vet ./...` clean; `go test ./...` all 12 packages ok; `go test -race
-count=1 ./...` all 12 packages ok; `make build` ok. Two environment-bound
timing issues were investigated to root cause and are NOT regressions:
TestRunStreamEmitsBothStreamsAndCancelsProcessGroup hangs whenever macOS
group-kill misses a just-forked background child (a plain-Go reproduction
with zero dash code hangs identically on this host; CI runs Linux) — the
test now preflights the host's group-kill behavior and skips with an
explicit reason where the platform can't do it, keeping the full assertion
on Linux; and one internal/server TempDir-cleanup race in
TestMCPMutationsRouteThroughOperations was fixed by waiting for terminal
operation records. No push performed.

## Resolution log (pass 7)

- 2026-09-17 (pass 7, round-2 audit at 1633875): 44 findings fixed (14
  partially, residuals recorded), 2 false-positive/partial claims
  dismissed with evidence, 18 deferred with rationale (merged above);
  UPSTREAM-1 and UPSTREAM-2 adoptions landed (A11, A38). Conventional
  commits reference the round-2 finding IDs.

## Resolution log (2026-09-18 hardening session)

- Identity cluster (commit 478337e): pass-6 A02 and the A08 residual (=
  pass-7 A04 residual) FIXED — unified principal store in users.json with
  per-principal AuthEpoch, unconditional per-request version checks for
  local and SSO sessions, issuer-namespaced OIDC identity, admin
  revocation endpoints, additive migration (empty principal set on legacy
  stores, duplicate subjects fail closed). Acceptance gates in
  internal/server/principals_test.go (issue -> revoke -> old token
  rejected for both kinds, role-change revocation, issuer scoping,
  concurrent revocation races under -race).
- Journal cluster (commit bb519ce): useteploy__teploy-dash-04 FIXED (and
  with it pass-6 A26's residual, pass-7 A16) plus the A12/A27
  (pass-6) / A12 (pass-7) ordering cores — append-only per-operation
  journal, configurable size+age+count retention, gap-event replay,
  bounded in-memory window with disk fallback, FIFO admission ordering.
  Tests in internal/operation/journal_test.go.
- Gates at the closing docs commit: `go vet ./...` clean; `go test ./...`
  all 12 packages ok; `go test -race -count=1 ./...` all 12 packages ok
  (two consecutive race runs clean); `make build` ok. README documents the
  new endpoints and retention env vars. No push performed.

## Resolution log (2026-09-18 residual-cluster session)

- Admission + attribution (commit a866cca): pass-6 A12/A27 remainder and
  pass-7 A12/A13 actor half — per-target admission budgets
  (TEPLOY_DASH_MAX_QUEUED_PER_TARGET, default 50; HTTP 429 on excess,
  idempotent replays pass) and Actor attribution on operations
  (local/sso/mcp; MCP tokens via mcp.WithToken context; retries attribute
  to the retrying principal). Tests in internal/operation/manager_test.go
  and internal/server/operations_test.go.
- Health contract (commit b8b2ecd): pass-6 A39 residual and pass-7 A47
  residual — /healthz + /readyz (store Ping both backends, per-channel
  persistence degradation with journal probe, degraded stays in rotation,
  unavailable 503), bounded operation-runner shutdown joins wired in main.
  Tests in internal/server/probes_test.go and manager_test.go.
- Transport (commit 73b5ef3): pass-6 A24 and pass-7 A32/A33 — SSE-only
  /api/logs/{server}/{app}, ws.go deleted, gate /ws/ special-cases
  removed, EventSource frontend. Tests in internal/server/logs_test.go.
- SSO admin surface (commit 38497af): Settings > SSO + per-user Revoke
  sessions against the landed revocation API; principalView carries
  last_sign_in.
- Accessibility basics (commit 050a4a4): pass-6 A49 / pass-7 A58 partial —
  labels, dialog focus traps, skip link, live regions; static verification
  only, interactive browser pass remains deferred (recorded above).
- Gates at the closing docs commit: `go vet ./...` clean; `go test ./...`
  all 12 packages ok; `go test -race -count=1 ./...` all 12 packages ok;
  `make build` ok. No push performed.

## 2026-09-19 round-3 source-code audit (pass 8)

Register for the independent round-3 audit pinned at reviewed commit
`2b8cad7b62f54600556558f2e0fc60900a2dc241` (74 findings, F001-F074; that
report's IDs, not pass 6/7's). Verification-heavy round: every finding was
checked against the current source before action; standing deferrals were
kept, confirmed new defects were fixed (High first), and no new
teploy-cli-owned defects were found (F024's explicit-targeting contract and
F047's server-qualified AppRef ride the existing A15/A35 records; the two
recorded UPSTREAM items were already fixed in the CLI and adopted).

### Fixed (27)

- F001 - installer checksum verifies the file it actually downloads (the
  release basename, not teploy-dash.tar.gz), plus bounded/validated
  latest-tag discovery, conditional temp env file, loopback UI guidance.
- F002 - a principal-only (SSO-only) users.json is a valid store: zero
  local users no longer locks every authenticated request out after
  restart; setup mode requires no users AND no principals.
- F003 - /api/auth/me answers one {mode, user} envelope in every mode,
  including an explicit disabled-mode answer instead of a 401 the settings
  page misread as viewer.
- F004 - users.json and mcp-tokens.json persist via durable.Replace
  (unique temp, sync, rename, dir sync); internal/store atomicWrite gains
  the post-rename dir sync.
- F007 - SSH cancellation covers NewSession and streaming for the client's
  whole owned lifetime (watcher released in Close).
- F008 - the ssh-agent socket's Signers/sign reads ride the handshake
  deadline.
- F009 - Client.Run captures through per-stream bounded writers with a
  typed ErrOutputLimit.
- F012 - shared ssh.NormalizeAddress for dial + reachability probe (explicit
  ports no longer double-wrapped in :22; IPv6 shapes validated).
- F013 - RunStreamStdin uses os/exec-owned writer adapters + immediate Run,
  so WaitDelay bounds inherited-pipe drains (scan-before-Wait defeated it).
- F014 - runBounded surfaces context.Canceled instead of normalizing the
  group-kill exit into a nil-error result.
- F015 - secret-stdin probes cache only VERIFIED outcomes; unverified
  probes fail closed for secret-bearing writes (env/kv/template vars).
- F016 - journal replay merges events+gaps in sequence order; zero/
  duplicate/regressing sequences are framing damage (no underflow, no
  sequence reuse after recovery).
- F017 - unterminated final journal record repaired by appending the
  newline (at load AND before the next append); storage read failures no
  longer truncate the journal.
- F018 - compaction targets a 75% watermark reserving the incoming record;
  suffix sizing is single-pass.
- F019 - failed admission closes the cached journal handle and removes the
  orphan journal file.
- F020 - age and count retention apply independently (negative max age no
  longer disables the count bound).
- F022 - Manager.Shutdown seals admission synchronously under its mutex;
  straggler HTTP requests get 503 ErrShuttingDown; a timed-out HTTP drain
  force-closes remaining connections.
- F023 - monitor/restore schedulers count whole goroutine lifetimes before
  launch; Stop(ctx) honors one shared 120s worker budget in main; the
  installer unit allows 180s (was 30s vs a ~200s worst case).
- F033 (ours half) - runCheck revalidates the generation after SaveCheck,
  before touching the transition baseline or alerting. Store-side
  revision CAS remains deferred (A19).
- F035 - restore scheduling uses a resettable one-shot timer recomputed
  after each completion (no startup-phased double runs).
- F036 - RunNow returns typed ErrAlreadyRunning; HTTP 409 instead of the
  stale record posing as the requested run's verdict.
- F037 (partial) - region joins the restore-result identity compare in
  both backends; SaveRestoreTestResult returns (applied, error) and the
  runner neither alerts nor advances state off a dropped result. The
  delete/recreate incarnation token remains deferred (A19-family).
- F038 (ours half) - the restore upsert preserves the previous verdict
  only when the target identity is unchanged (retarget clears it). The
  config/result read-modify-write race stays deferred (A24-family
  store-transaction split).
- F040 (DB half) - NucleusStore.GetChecks surfaces row-decode errors
  instead of silently skipping rows. Partial-error envelopes remain
  deferred (A22).
- F055 - the MCP app-logs tool applies CheckExit (non-zero CLI exit is a
  tool error, not successful text).
- F058 - every app-detail panel loader captures resource identity and
  drops late responses (was: only loadStatus).
- F059 - activateResource clears all resource-bound state (KV values/
  scope/generation, drafts, tab, busy flags); destroy() scrubs secrets.
- F063 - logout navigates only on an acknowledged sign-out; failures stay
  visible and retryable.
- F064 - theme storage access is throw-safe (bootstrap + toggle), progress
  -bar timers generation-guarded, duplicate x-init="init()" removed.
- F068 - discovery/instructions/temp-file edges fixed with F001.
- F069 - internal/server/users.json (a synthetic bcrypt-cost-4 fixture
  committed by accident with 2a44046; no test reads it) untracked and
  gitignored with the other credential-store names. No rotation needed —
  the hash was never a live credential.
- F072 - machine-capability probes require --json in the help output, not
  merely a zero exit.

### Deferred (mapped to the standing list)

F005 (A06 residual), F006 (A06/A09 origin config), F010/F011/F030/F031
(A31 protocol redesign; F032's core landed earlier as A53), F021 (dash-03
pending-persistence design), F024/F025/F026/F039 (A15/A13/A19 residuals),
F027/F028/F029 (A34/A37 residuals), F033 store-CAS + F034 (A19/A23),
F037 incarnation tokens + F038 store-transaction split (A19/A24 family),
F041/F042 (A22/A39 residuals), F043 (A40/A44), F044/F045/F046/F047/F048
(A35/A36/A37 family), F049/F050/F051/F052/F053 (A28/A18 residual + design
work), F054/F056 (A21 residual), F057 (A43), F060 (A47), F061/F062
(A51-family), F065/F066 (A50), F067 (A51/A63 residual), F070 (A22
residual refactor), F071 (P3 API consistency), F073 (deployment topology
— single-instance constraint documented), F074 (P3 metric contract).

### Residuals inside fixed findings

- F007: the full fake-SSH-peer regression (handshake completes, session
  open stalls, cancellation must close the transport promptly) is not yet
  an executed test — the ownership change is structural and unit-covered
  only at the address/capture level.
- F022/F023: the complete Lifetime barrier for EVERY admission surface
  (straggler handlers calling monitor Reload after Stop, manifest store
  joins) remains design work; the manager seal + shared budget + joined
  schedulers close the paths that could touch a closed store.

### Round-3 gates

`go vet ./...` clean (after gofmt); `go test ./... -count=1` all 12
packages ok; `go test ./... -race -count=1` all 12 packages ok; `make
build` ok; `node --check` on both frontend bundles. One environment note:
TestRunStreamEmitsBothStreamsAndCancelsProcessGroup still self-skips on
hosts failing the group-kill preflight (unchanged from pass 7; CI runs
Linux). No push performed.

## 2026-09-19 reported UI regressions — fixed

- Deployment cards now key by server + app name. Live fleet has two `lullmail`
  deployments; app-name-only keys broke Alpine rendering. Fleet API failures
  now show an error and Retry instead of an empty-success view.
- Proxy rows use their list position as the rendering key because Caddy route
  IDs are optional (all 203 live deploy-ovh entries have empty IDs).
- Operations now explains its purpose even when history is nonempty.
- Validation: Go suite; Chromium rendered all 45 fleet apps (including both
  lullmail instances), 203 blank-ID proxy rows, and an injected API error.

## 2026-09-19 round-4 source-code audit (pass 9)

Register for the independent round-4 audit pinned at reviewed commit
`ab0c6f7e7a90a2485c80edc5cbc919863b9df5f6` (65 findings, R01-R65; that
report's IDs). Verification-heavy round like pass 8: every finding was
checked against current source before action; standing deferrals were kept;
confirmed defects were fixed (High first); no new teploy-cli-owned defects
were found (no new upstream records needed).

### Fixed (32)

- R01 - restore verification resolves ONE registered target through a
  fail-closed error-returning resolver (SetTargetResolver), rejects
  unregistered servers at creation, and never falls back to
  alias-as-host or an empty (root-defaulting) user; the run records a
  failed verification instead.
- R03 - secret-bearing writes on a VERIFIED-unsupported CLI (env set, kv
  set, template vars) are refused with upgrade guidance unless the operator
  sets TEPLOY_DASH_UNSAFE_LEGACY_SECRET_ARGV=1; empty values keep the
  compatibility path.
- R04 (partial) - the mutation origin guard runs OUTSIDE the optional auth
  gate, so --no-auth still rejects cross-origin state changes. The
  configured-Host-allowlist part stays deferred with A06.
- R05 - sameOrigin (server + MCP) compares the FULL origin via a
  normalizing originKey (scheme+host+port, default ports explicit, case
  folded, userinfo/path/query rejected); scheme is inferred from TLS or a
  trusted proxy's X-Forwarded-Proto.
- R08 - password self-service requires a LOCAL session; SSO sessions are
  directed to their identity provider.
- R10 - baselineHeaders is the outermost middleware, covering 401/403/503
  responses generated by the auth gate.
- R11 (partial) - all groups.json mutations run as locked read-modify-write
  transactions in-process. Cross-process locking with the CLI stays
  deferred (A35).
- R12 - group rename collision answers 409 inside the transaction; group
  and project create/rename enforce a route-safe 1-64 name grammar
  (existing stores stay loadable).
- R13 - homepage replacement requires If-Match (428 absent, 412 stale);
  GET advertises the ETag; both UI editors round-trip it and reload on
  conflict.
- R14 - notification config read errors surface (startup, GET, and PATCH
  refuse unreadable/corrupt state instead of treating it as defaults); the
  read-merge-save-publication sequence is serialized.
- R15 - the server package's atomicFileWrite delegates to durable.Replace
  (unique temp, sync, rename, parent-dir sync).
- R17 - manager-wide admission budget (TEPLOY_DASH_MAX_LIVE_OPERATIONS,
  default 500) plus a global executor-concurrency cap
  (TEPLOY_DASH_MAX_CONCURRENT_OPERATIONS, default 8); slot waits are
  cancellation-aware; idempotent replays stay exempt.
- R21 - the idempotency replay check runs BEFORE Build and is rechecked
  inside the admission transaction; a replay no longer depends on current
  discovery/probe availability.
- R23 - events lost to append failures are accounted per operation and paid
  down with an explicit gap marker before the next retained event.
  Residual: a restart forgets unpaid marker debt (the failed events never
  entered the journal, so recovery sees no hole).
- R24 - a recovery event-append failure degrades visibly (Health + log)
  instead of failing New and disabling the whole operation service; the
  authoritative record save stays fail-closed.
- R25 - age retention runs on a lifecycle-owned hourly loop joined at the
  START of Shutdown; count-driven sweeps are unchanged.
- R27 - cloneOperation deep-copies Actor, AdmittedServer, StartedAt,
  FinishedAt, ExitCode; Actor is copied at admission too.
- R29 - manifests are size-bounded at the store (1 MiB) and per-app
  revision history has a deterministic quota (128 distinct revisions;
  re-registering known content is free).
- R30 - the YAML depth budget counts true recursion depth (mapping values,
  sequence elements, alias hops) instead of mapping-path length.
- R33 - each monitor scheduler captures its generation at construction
  under the lifecycle lock and passes it to every check; staleness is
  checked before network work, before persistence, and before the alert
  baseline. A stopped scheduler can no longer adopt a new generation with
  old configuration.
- R36 - restore-test configuration saves preserve the CURRENT stored result
  inside the store transaction (both backends); the handler no longer
  round-trips Last* values, so an edit cannot overwrite a verification that
  completed mid-edit.
- R38 (partial) - restore startTest counts its scheduler goroutine BEFORE
  releasing the lifecycle lock (the Stop/Add race). The full
  every-surface lifetime barrier stays deferred (F022/F023 residual).
- R39 - the HTTP listener is bound BEFORE any background service starts;
  listener failure and signals funnel through one shutdown epilogue; no
  log.Fatalf inside run.
- R41 - the policy transport carries no hidden phase deadlines; the
  per-check context owns the one total deadline.
- R42 - the dial loop divides the remaining budget across remaining
  addresses so a blackholing first address cannot starve a reachable
  sibling.
- R43 - file-store GetChecks orders "latest" by CheckedAt (stable,
  append-order tie-break) matching the Nucleus backend, including the
  runner's limit=1 transition baseline.
- R44 (partial) - /readyz public responses carry coarse state+code pairs;
  internal error detail goes to the log. The write-probe part of FileStore
  readiness stays deferred (probe files on an unauthenticated endpoint are
  a load/DoS question first).
- R45 - no-auth mode treats the operator as admin for internal-monitor
  policy (isEffectiveAdmin); authenticated mode is unchanged.
- R46 - TCP/ping monitor targets require a nonempty host and numeric
  1-65535 port; restore-test APP names use the deployment grammar (dots
  allowed) instead of the store-ID grammar.
- R47 (partial) - resolveServers/cliAppRun/collectFleetApps are
  context-aware; the fleet deadline is created before discovery; the local
  read error propagates (R49 partial). Context-free adapters remain
  (AccessoryVerifyBackup) — recorded as residual.
- R48 - capability probes run under a 5s deadline, share one in-flight
  result instead of queueing on a mutex held across the subprocess, and
  cache against executable identity + 1h TTL (a replaced CLI refreshes the
  answer without a restart).
- R50 - fleet refreshes are generation-guarded and uniformly single-flight
  (warmFleet joined the latch); a sweep started before a mutation cannot
  republish its stale snapshot as fresh.
- R51 - CheckExit returns a typed ExitStatusError; the health endpoint only
  accepts a COMPLETED non-zero exit as a verdict — transport failures with
  partial stdout are 502s.
- R52 - server rename and field updates must be separate requests (mixed
  changes answer 409; the UI sequences them); the authoritative record
  must be readable before anything changes (failed registry reads fail the
  edit).
- R53 - TEPLOY_DASH_SSH_INSECURE no longer enrolls observed keys into the
  canonical known_hosts; insecure sessions accept-and-forget, with loud
  guidance to enroll real keys for CLI delegation.
- R54 - MCP validates each present argument against its advertised schema
  type (deploy's domain can no longer be silently dropped as a wrong-typed
  optional); initialize params decode errors answer -32602.
- R55 - RunJSON decodes with json.Number and exactly-one-value semantics;
  integers above 2^53 survive the interface{} round trip.
- R56 - writeRawJSON treats empty --json output as a 502 dependency error,
  not data:null.
- R57 - raw-log SSE reassembles writer chunks into logical lines (CR/CRLF
  aware, 64 KiB line budget), emits JSON log events, and surfaces stream
  failures as an explicit stream-error event; browser consumer updated in
  the same change.
- R58 - the operation browser renders gap events as persistent warnings and
  decodes every payload-bearing event defensively.
- R59 - onerror refreshes status but never closes on a terminal snapshot;
  closure belongs to the replay-complete marker, which the server now also
  emits after draining a live stream; destroy() clears the source.
- R60 (partial) - both SSE paths set per-write deadlines via
  ResponseController, open with a comment frame, and the operation stream
  heartbeats every 15s. Continuous in-stream reauthorization stays
  deferred.
- R61 - operations-list polling captures a load generation + filter and
  skips overlapping polls; destroyed components can no longer publish or
  toast.
- R62 - operation history days are range-checked before Duration
  conversion (overflow can no longer wrap negative and disable retention);
  int env knobs are platform-bounded.

### False positive / already-correct (2)

- R12's claim that project rename lacked a collision check was already
  fixed in pass 7 (A07); the group-rename half of the finding was real and
  is fixed above.
- R34's premise that the runner never revalidates after SaveCheck was
  already fixed in pass 8 (F033); the store-side revision-CAS remainder is
  the standing A19 deferral.

### Deferred (with rationale; mapped to the standing list)

- R02 - FIXED 2026-09-23 (X03 first slice, see below): viewer secret reads
  are gone for new accounts (reveal.secrets capability; legacy accounts
  keep them until the explicit narrowing). R31 (heuristic scanning
  limits) remains deferred (scanning hardening, unrelated to the matrix).
- R04 (configured public-origin allowlist), R06 (login admission
  budgeting) - A06 residual origin-config work.
- R07 (SSO session TTL vs IdP token expiry) - policy decision: capping to
  ID-token expiry forces re-auth at token cadence; needs an owner decision
  on the stale-authorization window plus validated back-channel logout for
  immediate offboarding.
- R09 (canonical callback origin) - A09 residual.
- R16 (post-rename uncertainty policy) - F021/dash-03 pending-persistence
  design.
- R18 (unified mutation serialization) - A15 residual (queue conversion
  changes the frontend contract).
- R19 (pinned-target CLI contract) - A27 residual alias-fingerprint work;
  execution-time re-resolution already fails closed (pass 7 A14).
- R20 (principal-scoped idempotency) - LANDED 2026-09-22, second D02 slice
  (see the D02 idempotency-namespacing section below).
- R22 (per-operation terminal-record repair queue) - F021/dash-03 family.
- R26 (byte-based event-cache budgets + LRU eviction) - design work
  needing memory measurements; count/window bounds landed earlier
  (dash-04).
- R28 (manifest document version nonce) - additive store-schema + API +
  frontend contract change; content-hash precondition already bounds
  content races. A28-family.
- R32 (revision leases vs queued operations) - A28 lease design.
- R34 (store-side revision-conditional check commits) - A19 store-schema
  change; the generation fence (strengthened by R33) covers the common
  interleavings.
- R35 (config-persist + scheduler-apply as one transition) - A23
  per-resource coordinator redesign.
- R37 (restore-result incarnation tokens / ABA) - F037 residual, A19
  family.
- R38 (complete lifetime barrier for every admission surface) - F022/F023
  residual design work.
- R40 (partial-error inventory envelopes, reconciliation retry) - A22/A37
  protocol redesign.
- R44 (write-probe readiness) - needs a bounded, cached probe policy for an
  unauthenticated endpoint.
- R47 (context-free restore adapter) - AccessoryVerifyBackup deliberately
  keeps its delegate-bound lifetime (a manual run should survive a client
  disconnect); revisit with a runner-owned lifecycle context.
- R49 (fleet per-server observation envelope) - A37 envelope redesign.
- R60 (continuous stream reauthorization) - session revalidation
  mid-stream needs the epoch-check wiring through SSE handlers.
- R63 (browser lifecycle tests, govulncheck in CI) - A50 residual.
- R64 (non-root container), R65 (volume/state contract) - deployment
  coordination: changing the image user breaks existing root-owned volumes
  on upgrade; needs a planned ownership migration and a documented
  state/backup contract before shipping.

### Round-4 gates

`go vet ./...` clean (after gofmt); `go test ./... -count=1` all packages
ok; `go test ./... -race -count=1` all packages ok; `make build` ok;
`node --check` on both frontend bundles. Environment note: an Xcode license
prompt appeared mid-session on the dev host; builds/commits used
`GOFLAGS=-buildvcs=false` and the CommandLineTools git. No push performed.

## Resolution log (pass 9)

- 2026-09-19 (round-4 audit at ab0c6f7): 32 findings fixed (8 partially,
  residuals recorded), 2 partial claims dismissed with evidence, remainder
  deferred with rationale mapped to the standing list. Conventional commits
  reference the round-4 finding IDs.

## 2026-09-21 D01 first slice — fleet observation envelope (A37/R49, part)

Bounded backend slice of programme workstream D01 ("a fleet view that tells
the truth"). NOT a closure of A37/R49/R40 — the protocol redesign continues;
what landed:

- `GET /api/fleet` returns one observation envelope per configured server,
  every server every time. Envelope: stable ID (deterministic
  `srv-<sha256(name)[:16]>` — server names are the only identity the CLI
  server list exposes, so the ID is name-derived; cross-rename stability
  needs the A35 server-scoped AppRef migration in the CLI contract), last
  success timestamp, collection timestamp, freshness enum
  (fresh/stale/unknown, threshold `fleetFreshAfter` = 2m, aligned with
  observationStaleAfter), partial error, source, and last-known apps.
- An unreachable/degraded server is present with its error + last-known apps
  (previous envelope merged per sweep by ID); it never vanishes from a
  successful partial response. Evidence pre-fix: the old collector logged
  the per-server error and dropped the server, and `publish` overwrote
  `lastGood` with the successful subset, destroying the flapping host's
  last-known apps too (server.go:1556-1571 at 84fdc6d).
- Bounded concurrency (`fleetMaxConcurrentProbes` = 8 worker pool; was one
  goroutine per server, unbounded) and a per-server probe timeout
  (`fleetServerProbeTimeout` = 10s) so one slow host delays only itself;
  the 30s R47 sweep deadline still bounds discovery + sweep.
- `/api/apps` and the MCP list tool keep their exact flat contract (current
  sweep's successful apps only; all-servers-failed still errors 502) — the
  honesty lives on the new endpoint; zero-success sweeps no longer clobber
  the last-known app cache.
- Tests: internal/server/fleet_test.go — all-healthy; unreachable host
  present with error + freshness unknown while siblings stay fresh (the
  load-bearing assertion, red-first: /api/fleet 404 + the vanished host
  captured at 84fdc6d); failed sweep retains last-known apps/last-success;
  slow host bounded under timeout x 4; the cap forces >= 2 waves over 16
  probes; duplicate app names across servers stay distinct in both shapes.

Remaining D01 scope (next slices): readiness-vs-running-vs-desired-state
separation per app and operation-progress projection (needs the CLI machine
contract to expose desired state); per-server refresh backoff (a flapping
host is currently re-probed at the same 60s cadence as healthy ones);
groups.json migration onto server-scoped AppRefs (A35, CLI coordination);
UI depth LANDED 2026-09-22 (second slice below — per-server
freshness/error rendering on the Servers page); R40's inventory-level
partial-error envelopes for the remaining list reads.

## Resolution log (D01 slice)

- 2026-09-21: first bounded slice landed as described above. Gates at the
  working tree (uncommitted): `go vet ./...` clean; `gofmt -l` clean;
  `go test ./... -count=1` all packages ok; `go test -race -count=1
  ./internal/server/` ok; `make build` ok. Frontend untouched (no bundle
  change to node --check). No push performed.

## 2026-09-22 D02 first slice — durable operations with honest uncertain outcomes

Bounded slice of programme workstream D02. It completes the contract AROUND
the existing manager/FIFO/journal/cancellation features (all preserved);
it does not close the deferred D02-adjacent items listed below.

**What landed — restart reconciliation (piece a):**

- On recovery, mid-flight records (queued/running/stopping) are marked
  `interrupted — outcome unknown` and carry a durable `Reconciliation`
  object. "Interrupted" describes the coordinator, never the target: no
  retry is offered until a receipt answers (previously the record said
  "verify remote state and retry" and `Retry` accepted immediately — the
  blind re-offer this slice removes).
- `Retry` refuses with a typed `ErrReconciliationPending` (API 409) while
  the state is `reconciling`; after `reconciled-applied` /
  `reconciled-not-applied` / `needs-manual-check` lands, retry is an
  explicit re-authorization again (lineage preserved). Pre-D02 interrupted
  records (nil Reconciliation) keep the old explicit-retry contract.
- A background reconcile loop (joined at Shutdown, per-read bounded by
  `receiptReadTimeout` = 15s, shutdown-canceled reads left reconciling for
  the next boot — "context canceled" is not an answer) runs the CLI's
  read-side receipts via an injected `ReceiptReader`. The production reader
  (internal/server/receipts.go) answers from `teploy app list --host
  <admitted-host> --json` — the same machine read the fleet uses — against
  the operation's ADMITTED target snapshot (A14): deploy = app present AND
  a container running exactly the requested image (presence without the
  image pin, or an unpinned image, is needs-manual-check with the exact
  reason — never a guess); remove = app absent; every other kind answers
  `no receipt reader for kind %q`. Read failures are needs-manual-check
  with the exact error, never a silent "failed". No receipt reader
  configured = every interrupted record labeled needs-manual-check with
  that reason at recovery time.
- The reconcile loop only READS: nothing is ever auto-retried by the
  restart path (A08 preserved and re-asserted in the new tests).

**What landed — cancellation states (piece b):**

- requested -> stopping/reconciling -> canceled | already_committed, every
  transition persisted and visible in the operation stream. New statuses:
  `stopping` (non-terminal; holds the runner slot while the outcome is
  determined) and `already_committed` (terminal; not retryable — the work
  is done).
- A cancel observed mid-flight no longer records plain "canceled": the
  receipt decides. Applied -> `already_committed`, message says the effect
  stood and NO rollback was performed, evidence on the record
  (`Reconciliation{state: reconciled-applied, evidence}`). Not applied ->
  `canceled` with the evidence. No answer (reader unavailable/unsupported
  kind/read failure) -> `canceled` with "outcome could not be verified:
  <exact reason>" and `needs-manual-check` on the record — cancellation is
  real (dash stopped waiting) but the effect's fate is labeled unknown.
- Cancel before start never consults a receipt (effect provably never
  began). A second Cancel while stopping is refused (`ErrNotCancelable`).
  During bounded shutdown the receipt read is skipped (shutdown stays
  fast); the record says the outcome is unknown. A `stopping` record left
  by a dying process recovers as interrupted and reconciles like any other.

**API surface (additive):** `Operation.reconciliation`
  `{state: reconciling|reconciled-applied|reconciled-not-applied|
  needs-manual-check, reason, evidence, checked_at}`; new statuses in the
  list filter; retry-pending maps to 409.

**TDD evidence (internal/operation/reconcile_test.go,
internal/server/receipts_test.go):** both mutations were written red
against pre-D02 behavior and verified red before implementation
(blind-retry: `TestRestartDoesNotReofferRetryBeforeReconciliation`;
silent-loss: `TestCancelDuringRunDoesNotRecordCertaintyItDoesNotHave`).
Post-implementation mutation checks (gate neutered; receipt branch
neutered) each fail their test; restored, all pass.

**Remaining D02 scope (next slices):**

- Idempotency namespacing by principal/resource: LANDED 2026-09-22 (see the
  D02 idempotency-namespacing section below).
- Queue bounds by PRINCIPAL (per-target and global budgets exist; the
  role/policy matrix prerequisite stands).
- Pin target identity + manifest revision at admission is partially there
  (AdmittedServer, A14) — manifest revision leases vs queued operations
  remain A28/R32 design work; R19 alias-fingerprint admission checks
  remain deferred.
- Receipt coverage: rollback / template_install / manifest_apply /
  app_lifecycle / maintenance have no decidable receipt yet (all answer
  needs-manual-check with the exact reason); deploy-without-image-pin and
  presence-without-image-match deliberately stay manual.
- Startup reconciliation is sequential (bounded, but N interrupted ops =
  N serial reads); no retry/backoff loop for needs-manual-check records.
- Reconciling canceled/already-committed TERMINAL records after the fact
  (e.g. an unverified cancel later becomes answerable) — needs a
  re-reconcile surface; also the cancel_requested recovery path (A09)
  still resolves as canceled without a receipt check.
- Stream resume-by-sequence exists; operation-stream UI depth (rendering
  reconciliation states, hiding Retry while reconciling — the button
  currently surfaces the 409 message) is frontend work, same posture as
  the D01 slice (API is the contract).
- Terminal-outcome repair debt (R22/F021 family): failed terminal-record
  persists during cancel resolution surface via Health degradation but
  have no repair queue.

## Resolution log (D02 slice)

- 2026-09-22: first bounded slice landed as described above. Gates at the
  working tree (uncommitted): `go vet ./...` clean; `gofmt -l` clean;
  `go test ./... -count=1` all packages ok; `go test -race -count=1
  ./internal/operation/ ./internal/server/` ok; `make build` ok. Frontend
  untouched (no bundle change to node --check). No push performed.

## 2026-09-22 D02 second slice — idempotency namespacing (A12/A13/R20)

Keys are scoped to the principal that submitted them (programme demand:
"namespace idempotency by principal/resource"). Closes the collision defect
(two principals using the same client key — one received the other's
operation, live and across restarts) and the unbounded key namespace.

**Design:**

- Namespace = `IdempotencyScope(actor)`: `local:<username>`, `sso:<subject>`,
  `mcp:mcp-token/<id>`, or the explicit `local:no-auth` principal
  (`NoAuthScope`) for nil actors. In auth mode every API request carries a
  session before enqueue, so nil actor at the boundary IS no-auth mode —
  named explicitly so its keys never collide with any authenticated
  principal's. Derived inside Enqueue; `Actor` (attribution) is unchanged.
- The in-memory index keys on `idemKey{principal, key}` (a struct — no
  separator-character collision is forgeable). Same principal + same key =
  replay/conflict exactly as before; different principals, same key =
  independent operations, never shared.
- Persisted namespace: the record carries `IdempotencyPrincipal` next to
  `IdempotencyKey`; restart restores the index from records within the same
  namespace. Legacy pre-namespacing records restore into a `""` namespace no
  namespaced replay matches — an upgrade can never replay one principal's
  operation to another; the cost (a replay in flight across the upgrade
  enqueues new work) is bounded by the window and accepted.
- Bounded window: `IdempotencyWindow` (default 24h; negative disables;
  env `TEPLOY_DASH_IDEMPOTENCY_WINDOW`), measured from the admitted
  operation's creation. Enforced at lookup, at restart restore, and on the
  retention-sweep cadence (expired entries pruned). Past the window the key
  is reusable for new work. MCP tokens already carry per-token namespaces
  the moment a tool starts sending a key (A19 residual wiring).

**TDD evidence (internal/operation/idempotency_test.go,
internal/server/operations_test.go):** red-first against pre-slice behavior
— `TestIdempotencyKeyNamespacedByPrincipal`,
`TestIdempotencyNamespacingSurvivesRestart`,
`TestIdempotencyNoAuthScopeIsItsOwnPrincipal`,
`TestOperationIdempotencyNamesBySessionPrincipal` all failed on the
un-namespaced code (bob received alice's operation, `replayed=true`, both
live and post-restart) before implementation; green after. Mutations
verified: principal dropped from the index key → the three namespacing
tests fail; window check removed from lookupReplayLocked →
`TestIdempotencyWindowExpiresKeys` fails; restored, all pass.

**Remaining D02 scope:** per-PRINCIPAL queue bounds (per-target + global
budgets exist; needs the role/policy matrix); operation-stream UI depth +
stream resume-by-sequence hardening on the events surface (replay machinery
exists; rendering reconciliation states / hiding Retry-while-reconciling is
frontend work); terminal-outcome repair queue (R22/F021 family); receipt
coverage for rollback/template_install/manifest_apply/app_lifecycle/
maintenance; sequential startup reconciliation + needs-manual-check
backoff; re-reconcile surface for terminal records and the cancel_requested
recovery path (A09); MCP key-passing adoption LANDED 2026-11-30 (branch
`feat/mcp-ops-audit`).

## 2026-09-22 D01 second slice — fleet UI depth (A37, UI half)

The Servers page consumes `/api/fleet` additively: cards merge the
`/api/servers` config with each server's observation envelope —
freshness chip (fresh green / stale amber / unknown red; hidden when fleet
data is unavailable), the exact error of an unreachable host, its
last-known app count ("N apps (last known)") and last successful
observation time ("never observed successfully" when it has none), the
stable envelope ID, and a dot that reflects observation truth. Unreachable
servers remain visible — D01's core promise, now user-facing. Fleet-only
servers (the local fallback) also stay visible. `/api/fleet` failure leaves
the cards exactly as before (catch → null, no freshness/error chrome);
`/api/apps` consumers untouched.

**Tests:** `cmd/teploy-dash/frontend-test/servers_page.test.mjs` — zero-
dependency node component test per the repo's no-build/no-CI-Node
convention: loads app.js under stubbed browser globals, captures the Alpine
factories, drives `serversPage.load()` against stubbed `/api/servers` +
`/api/fleet`. Asserts: unknown-freshness server exposes its exact error +
last-known count + last-success time and distinct dot classes; fresh server
carries no error chrome; fleet-unavailable renders no freshness chrome on
any card; fleet-only servers stay visible; plus a static template tripwire
(the card must bind freshnessLabel/unreachableMeta/s.error). Red-first:
failed on the pre-slice component (no freshness surface). Mutations
verified: merge ignoring envelope freshness/error → 4 failures; template
bindings stripped → 3 tripwire failures; restored, all pass. Live-browser
verification: Chromium DOM (stubbed APIs) shows alpha=Fresh/no error block,
beta=Unknown + exact ssh error + "3 apps (last known) — last successful
observation ...", gamma=Stale.

**Remaining D01 scope:** readiness-vs-running-vs-desired-state separation
per app + operation-progress projection (both need the CLI machine contract
to expose desired state); per-server refresh backoff; groups.json migration
onto server-scoped AppRefs (A35, CLI coordination); R40 inventory-level
partial-error envelopes for remaining list reads.

## Resolution log (2026-09-22 second slices)

- 2026-09-22: D02 idempotency namespacing + D01 fleet UI depth landed as
  described above (working tree, uncommitted). Gates: `go vet ./...` clean;
  `gofmt -l` clean; `go test ./... -count=1` all packages ok;
  `go test -race -count=1 ./internal/operation/ ./internal/server/` ok;
  `make build` ok; `node --check` on both bundles; node component test ok.
  No push performed.

## 2026-09-22 D08 slice — monitor races + durable alert delivery

Bounded slice of programme workstream D08 ("monitor edit/delete/recreate
races, failed persistence, notification retry and backend restart preserve
intended schedules and report failures"). Two pieces landed (recon showed
restart schedule preservation itself was already covered by persisted
monitor state + transactional delete; the live defects were the store-side
CAS and the fire-and-forget alert path).

**What landed — piece a: store-side incarnation CAS on check commits
(pass-6 A19 / pass-7 A19 / round-3 F033 store half / round-4 R34, monitor
half of the F037-R37 incarnation-token family):**

- `Monitor.Incarnation` (store-assigned, monotonic per store across edits
  AND delete+recreate — an in-process clock plus the stored value as floor,
  so a recreated ID never reuses the deleted incarnation's number: no ABA
  against an in-flight check). `SaveMonitor(m *Monitor)` assigns it and
  updates the caller's copy; a client-supplied value is never trusted.
- `SaveCheck` is now a compare-and-swap: `(applied bool, err error)`,
  mirroring `SaveRestoreTestResult`. FileStore reads the stored monitor
  inside the lock and drops the row when the monitor is absent (deleted
  mid-check — the old O_APPEND|O_CREATE re-created the history file and the
  dead incarnation's row survived, which a same-ID recreate then inherited
  as a phantom transition baseline and polluted stats) or when the stored
  incarnation differs (edited/recreated mid-check). NucleusStore does the
  same with `INSERT ... SELECT WHERE EXISTS (monitors.id AND incarnation)`
  and reports zero affected rows as applied=false (additive
  `ADD COLUMN IF NOT EXISTS incarnation`, same pattern as allow_internal).
- The runner stamps each check with the scheduler-captured configuration's
  incarnation and honors applied=false: no baseline mutation, no alert, a
  log line — the store is the commit authority (the R33 generation fence
  stays as the in-memory guard; the CAS is the persisted one).

**What landed — piece b: durable alert outbox (A40 / pass-7 A44 / F043,
first slice):**

- `internal/outbox`: every monitor alert enqueue persists to an append-only
  JSONL journal in the data dir (`alert-outbox.jsonl`, one full record per
  transition, folded by delivery id on load; torn tail dropped, corrupt
  middle line fails loudly). A single worker attempts due deliveries
  through `Dispatcher.SendSync` (new synchronous verdict API; the old
  `Send` remains the documented fire-and-forget for the restore runner).
- Retry with exponential backoff (base 30s, max 30m — configurable), dead-
  letter after 5 attempts; the journal is compacted to the newest 250
  records (durable.Replace), never dropping pending (undelivered) records.
- Visibility: `GET /api/monitors` and `GET /api/monitors/{id}` carry a
  `delivery` object per monitor — status (pending/delivered/dead_lettered),
  attempts, the exact last failure, its timestamp, and the next retry time.
- Restart: pending deliveries resume (attempt count carries over),
  delivered ones are never re-sent (delivery-id dedupe = deterministic
  sha256 of monitor+status+occurrence). Semantics are at-least-once per
  channel; the config is re-read at every attempt so a Settings PATCH
  fixes pending retries with no rewiring (the PATCH no longer replaces the
  monitor runner's alerter — that would have bypassed the outbox).
- Wiring: `main` refuses to start on an unwritable journal (A32
  discipline); shutdown joins the worker inside the shared F023 budget.
  Monitor transitions go through the outbox; restore-test alerts keep the
  direct dispatcher (remainder below).

**TDD evidence:** red-first — a pre-fix probe documented the resurrect-
after-delete defect in behavior (`TestRedProbe_SaveCheckAfterDelete-
ResurrectsHistory`, run red then removed; final form in
internal/store/incarnation_test.go), and the outbox/monitor test files were
written against the not-yet-existing API (compile red captured). Mutations
verified then restored: CAS equality neutered in FileStore.SaveCheck →
`TestSaveCheckRequiresCurrentIncarnation` fails; dead-letter bound neutered
→ `TestRetriesWithBackoffThenDeadLetter` and
`TestUnreadableConfigRetriesAndSurfaces` fail; delivery field hidden from
the monitor detail response → `TestMonitorDetailExposesDeliveryStatus`
fails. Restart preservation (piece c) pinned by
`TestStart_PreservesIntendedSetAcrossRestart` (deleted stays unscheduled
and checkless, edited monitor's incarnation carries into its restarted
checks) and the outbox restart tests.

**Audit items closed by this slice:** pass-6 A19 + pass-7 A19 (store-side
revision-conditional check commits — the monitor/check half; the
restore-result conditional commit was already F037-fixed), R34 (was the
standing A19 deferral), the monitor half of the F037/R37 incarnation-token
family. A40/A44/F043 move from "best-effort by design" to first durable
slice (not fully closed — remainders below).

**Remaining D08 scope (next slices):**

- Restore-test alerts still bypass the outbox (direct dispatcher); routing
  them through it needs the restore runner's Alerter widened like the
  monitor runner's.
- Per-channel delivery accounting: a webhook that succeeded before an
  email failure is re-sent on retry (at-least-once per channel). Exposing
  the delivery id in webhook/email payloads so receivers can dedupe is an
  additive contract change.
- Backend consistency contracts JSONL vs Nucleus: the outbox journal is a
  data-dir file in BOTH backend modes (monitors/checks live in the store;
  alert delivery state does not). Moving it onto the Store interface with a
  Nucleus table is the alignment work, recorded here per the D08 mapping.
- Capacity guidance: outbox defaults (5 attempts, 30s→30m backoff, 250
  retained records, 5s poll) are asserted by tests but not documented in
  README; alert volume beyond human-scale (flapping monitors at 10s
  interval) is unbounded enqueue-wise — a per-monitor transition-rate limit
  is future work.
- Durable next_due_at for monitor schedules (pass-7 A25 residual,
  store-schema addition): restarted monitors still fire their first check
  immediately rather than waiting the true remainder (restore tests derive
  from LastRunAt; monitors do not persist a schedule anchor).
- The A23/R35 config-persist + scheduler-apply single-transition redesign
  remains the standing umbrella for the residual interleavings the CAS now
  bounds but does not eliminate (e.g. a reload whose SaveMonitor succeeded
  but whose scheduler teardown was cut short by shutdown).

## Resolution log (D08 slice)

- 2026-09-22: D08 bounded slice landed as described above (working tree,
  uncommitted). Gates: `go vet ./...` clean; `gofmt -l` clean;
  `go test ./... -count=1` all 12 packages ok; `go test -race -count=1` on
  internal/store, internal/monitor, internal/alert, internal/outbox, and
  internal/server ok; `make build` ok. Frontend untouched (no bundle change
  to node --check). No push performed.

## 2026-09-22 D03 first slice — onboarding preflight foundation

Bounded backend-first slice of programme workstream D03 ("provide distinct,
understandable entry points... BEFORE asking for application details, show
host connection/capability readiness"). This is the preflight foundation,
not a closure of D03 — the four entry points' full journeys, plan preview,
error-recovery flows past the first rung, and the template catalog remain
(recorded below).

**Recon (what existed):** servers are registered through the CLI's
servers.yml (`teploy server list --json` via resolveServers; dash adds via
/api/config/servers); the only connectivity check was the `online` flag
from a 2s TCP dial to the SSH port on /api/servers (tcpReachable); the
local CLI capability surface existed as /api/capabilities (version +
machine-interface --help probes, cached); per-host specifics existed only
as the Servers-detail `teploy server status <name> --json` read (docker
installed/version, disks with available bytes, caddy routes, scoped
errors). The deploy forms (projects page + project detail) collected
app/image/domain/server/port and posted /api/deploy with NO host check
before or during — app details were asked before any host readiness.

**What landed — preflight endpoint (internal/server/onboarding.go):**

- `GET/POST /api/onboarding/preflight?server=<name|candidate-host>` (POST
  accepts `{"server": ...}`) returns one readiness envelope per probe in
  the D01 style: stable ID, known/collected-at/error/source + a checks
  array. Each check: `name` (teploy_cli, machine_interface, ssh,
  host_read, docker, disk, caddy), `result` (pass|fail|unknown),
  `severity` (blocking|warning), detail, and an actionable remediation
  string on every non-pass (the recovery-from-failures first rung).
- Sources: CLI capability cache (teploy_cli + machine_interface),
  tcpReachable on the F012-normalized address (ssh), `teploy server status
  --json` (host_read + docker/disk/caddy specifics; scoped machine errors
  fail their check with the exact message — the reachable-degraded shape),
  with the SSH-executor fallback (uptime/free/df/docker ps round trip)
  when the CLI lacks the machine interface: disk parsed from the df
  figures, docker/caddy honestly UNKNOWN at warning tier (the fallback
  cannot verify daemon state).
- D01 envelope conventions: unknown server name → 200 with `known:false`,
  the error naming it, blocking checks unknown, plus a bare-reachability
  probe when the ref parses as a candidate host; discovery failure → the
  envelope carries "server discovery failed: ..." — never a dropped body.
  Disk tiering: <1 GiB blocking, <5 GiB warning. Caddy failures are
  warning-tier (deploys queue; domains would not answer). Whole probe
  bounded by a 20s timeout; SSH dial 3s (vars, test-tightened).

**What landed — flow gating (additive):**

- `GET /api/onboarding/entry?server=<name>` → `{server, gated, reason,
  preflight}`: gated with "no server selected" when the param is absent;
  gated with the blocking checks named (or the envelope error) when
  readiness fails; `ready` derives from no blocking failure plus the core
  path (teploy_cli/ssh/host_read) having PASSed — an unknown core check
  gates like a failure because nothing about the target was verified.
- `/api/deploy` and every other direct creation path keep their exact
  contract (recorded as a D03 follow-up to route them through preflight
  deliberately). The UI gates: both deploy forms (projects page + project
  detail) fetch preflight on server selection, render a readiness panel
  (severity-classed checks, remediation hints, re-check button), and
  disable Deploy while a blocking check fails, readiness is loading/
  unknown, or the preflight itself errored — warnings render non-blocking.
  Late preflight responses are dropped when the selection changed (A50).

**TDD evidence:** internal/server/onboarding_test.go written red first
(compile-red captured: endpoint and symbols absent) — healthy (all checks
pass, ready, version + disk detail carried), reachable-degraded (docker
daemon down via scoped machine error → blocking fail with exact message +
remediation, envelope present), unreachable (ssh + host_read fail
blocking, docker/disk/caddy unknown, envelope not dropped), unknown
server name (visible error, known:false, not dropped), discovery failure
(visible error, never empty success), POST body form, and the gating
matrix (healthy → not gated; docker down → gated with docker named; no
server → gated). Mutations verified then restored: preflightReady
neutered (degraded reads ready) → TestOnboardingEntryGatingStates,
TestOnboardingPreflightDockerDownIsBlocking, and
TestOnboardingPreflightUnreachableServerNotDropped all fail. Frontend
(cmd/teploy-dash/frontend-test/onboarding_preflight.test.mjs, node-test
convention): blocking gates canDeploy with remediation surfaced, warnings
non-blocking, healthy + complete form deployable, preflight-fetch failure
gates as unknown, no-server gates, stale-response drop, plus index.html
tripwires (both forms bind preflightChecks/preflightCheckClass/
preflightError/canDeploy/check-remediation). Frontend mutations verified
then restored: canDeploy ignoring preflight.ready → gating assertion
fails; :disabled canDeploy bindings stripped → both tripwires fail.

**Remaining D03 scope (next slices):**

- The four entry points' full journeys: existing image, Git repository,
  supported Compose stack, maintained template — today only the image path
  exists (deploy form); Git/Compose entry points are not built.
- Route the direct creation paths (/api/deploy, template install, MCP
  deploy tool) through preflight deliberately — currently additive-only
  (API consumers keep the direct contract by design this slice).
- Error recovery flows past the first rung: preflight remediation strings
  exist; wrong-DNS / registry-denial / missing-env / failed-readiness
  recovery needs the deploy-failure surfaces (operation events + app
  health) wired to the same remediation vocabulary, and a
  "successful onboarding ends at a real responding application" end-state
  (post-deploy readiness verification against the app health probe).
- Plan preview (what will be created/changed before confirm).
- Template catalog depth (the maintained-template entry point's list,
  compatibility metadata).
- Preflight result caching/backoff: each request probes live (bounded);
  a poll-heavy UI could warrant a short TTL cache keyed like the fleet
  probe timeout pattern.

## Resolution log (D03 slice)

- 2026-09-22: first bounded slice landed as described above (working
  tree, uncommitted). Gates: `go vet ./...` clean; `gofmt -l` clean;
  `go test ./... -count=1` all 12 packages ok; `go test -race -count=1
  ./internal/server/` ok; `make build` ok; `node --check` on both
  bundles; both node component tests (servers_page, onboarding_preflight)
  pass. No push performed.

## 2026-09-23 X03 first slice — capability matrix, backend-first (A10/R02/A43)

Bounded backend-first slice of programme workstream X03 ("roles backed by
resource-scoped capabilities... Default viewers do not receive env/KV
secret contents... a visible migration and explicit legacy profile rather
than silently changing every account"). Closes the standing policy
deferral A10/R02 (pass-6 A10 residual, pass-7 A43, round-4 R02 — "needs
an approved role matrix + migration": the matrix and the migration landed
here) and unblocks the D02 remainder's per-PRINCIPAL budget carving.

**What landed — capability registry (internal/caps, new package):**

- 8 stable tokens: view.metadata, reveal.secrets, execute.deploy,
  execute.mutate, restore.data, administer.credentials, administer.users,
  view.logs. Shared by the session gate and the MCP surface so both
  principal kinds speak one vocabulary. Validate/Normalize fail closed at
  write boundaries; loading drops unknown tokens (forward-compat) instead
  of bricking the store.
- Presets: viewer = view.metadata; editor/operator = viewer +
  execute.deploy + execute.mutate + view.logs; admin = all. Legacy sets
  (FROZEN, per role): viewer/editor keep reveal.secrets + view.logs
  (today's documented viewer value access), editor/admin add restore.data
  (editors could run restore verifications), admin = all.

**What landed — enforcement (internal/server/caps.go + gate seam):**

- The route table `requiredCapabilities(method, path)` annotates every
  route class; the check REPLACED the old role-rank check inside
  authGate.wrap, enforced against the LIVE capability set rebuilt from the
  principal row on every request (same seam and freshness discipline as
  the live role read). 403s name the missing capability. Fail-closed
  defaults preserved: unclassified mutation = execute.mutate, read =
  view.metadata.
- Load-bearing separations: GET env (values) and GET kv/value require
  reveal.secrets; NEW `GET /api/apps/{s}/{a}/env/keys` is the
  viewer-visible metadata variant (names only, same reduction as the MCP
  list_env_keys contract; env reads moved onto the injected CLI runner
  like kv, making the split hermetically testable); deploy-class POSTs =
  execute.deploy; env/kv writes + monitor/group/homepage/manifest
  mutations = execute.mutate; the whole restore-tests mutation surface =
  restore.data; users/SSO = administer.users; mcp-tokens/config-servers/
  registries/notifications = administer.credentials; /api/logs + app log
  + accessory logs = view.logs; /api/auth/me + /api/auth/password are
  capability-free (self-service identity).

**What landed — the honest migration:**

- dashUser/dashPrincipal gained `capability_profile` + `capabilities`
  (additive JSON; absent profile = legacy). Existing installs' accounts
  map to the legacy profile with today's effective permissions — never
  silently narrowed, never silently widened, preserved across restarts
  (pinned by tests). New accounts are created on presets.
- Settings surface: GET /api/users lists profile + effective capabilities
  per account; `POST /api/users/{u}/narrow-to-preset` is the explicit
  narrowing click — no epoch bump needed: capabilities are re-read live,
  so the SAME session is narrowed on its next request (tested).
  `PUT /api/users/{u}` with `{"capabilities":[...]}` stores a custom set
  (empty = deliberately locked; the "custom" profile marker prevents an
  empty set round-tripping back to the legacy default). Role and
  capabilities changes are one-per-request. UI: Settings → Users shows
  the profile (legacy flagged) + Narrow to preset button.
- /api/auth/me answers `capabilities` in every mode (disabled mode =
  full set), so the frontend can pick panel shapes: the env panel loads
  env/keys for metadata-only sessions (values render "(restricted)", no
  toggle), the KV Reveal button hides without reveal.secrets.

**What landed — MCP machine principals:**

- mcp.Token gained an explicit capability set recorded at mint: default =
  operator-minus-secrets (view.metadata, execute.deploy, execute.mutate,
  view.logs — documented in README; no MCP tool reveals secret values
  anyway), read_only mints = view.metadata, `CreateWithCapabilities`
  validates and rejects empty sets (round-trip widening guard). Every
  tool declares RequiredCap; tools/list hides unauthorized tools and
  tools/call refuses with the capability named. Legacy tokens (nil
  capabilities, pre-X03 files) derive their set from read_only exactly as
  before — pinned by test. POST /api/mcp-tokens accepts a capabilities
  array; GET lists the effective set.

**TDD evidence:** red-first — internal/caps/caps_test.go,
internal/server/caps_test.go, internal/mcp/caps_test.go written against
the not-yet-existing API (compile red captured: registry/presets/
requiredCapabilities/CreateWithCapabilities undefined). Post-implementation
mutations verified then restored: gate check neutered (never denies) →
TestViewerCannotRevealSecretValues + TestNarrowToPresetTakesEffectImmediately
fail; MCP tool check neutered → TestToolEnforcementNamesMissingCapability
fails; frontend loadEnv ignoring canRevealSecrets → env_caps component test
fails (2 assertions). Matrix per route class: viewer lists apps/kv keys but
env GET and kv/value 403 naming reveal.secrets and env/keys returns
names-only; operator deploys (202 via /api/operations) but cannot reveal
unless granted (custom grant → 200 with values) and cannot administer; admin
all; legacy viewer/editor/admin keep exact prior behavior incl. restart;
narrowing click effective on the same live session; MCP default/read-only/
custom/legacy scoping; whoami exposes capabilities.

**Audit items closed by this slice:** pass-6 A10 residual + pass-7 A43 +
round-4 R02 (the approved role matrix + migration the deferral waited
for); the A42-residual capability-view is subsumed by whoami capabilities.

**Remaining X03 scope (next slices):**

- Custom-role UI (the storage + API + validation landed; Settings only
  offers narrowing — a capability editor for custom sets is frontend
  work). D06-adjacent.
- Per-PRINCIPAL queue budgets (D02 remainder; prerequisite now cleared).
- OIDC mapping: principals carry the profile fields, but no IdP
  claim → capability mapping exists yet (roles stay IdP-authoritative;
  a capabilities claim + auto-narrowing policy is design work).
- Audit-log actor fields: operations carry Actor (A27) but not the
  capability set that authorized them; recording the granted-at
  capability per admission is additive schema work.
- Stream/export revocation within policy: SSE streams (logs, operation
  events) authorize at connect; continuous mid-stream reauthorization
  remains deferred (R60) — a capability revoked mid-stream takes effect
  on the next connect.
- Secret-bearing config reads (notifications/registries list payloads)
  are administer.credentials like before; splitting their secret_set
  metadata from values would follow the env/keys pattern if ever needed.

## Resolution log (X03 slice)

- 2026-09-23: first bounded slice landed as described above (working
  tree, uncommitted). Gates: `go vet ./...` clean; `gofmt -l` clean;
  `go test ./... -count=1` all 13 packages ok; `go test -race -count=1`
  on internal/caps, internal/mcp, internal/server ok; `make build` ok;
  `node --check` on both bundles; all three node component tests
  (servers_page, onboarding_preflight, env_caps) pass. No push performed.

## 2026-09-23 D04 first slice — git-source identity + webhook delivery (backend-first)

Bounded backend-first slice of programme workstream D04 ("store canonical
forge/repository identity, immutable revision, credential scope and webhook
delivery identity; handle revoked permissions, private repos, monorepos,
changed default branches and deleted refs"). Recon showed dash had NO
git-source model, so this slice CREATES the foundation; it is not a closure
of D04 (remainder below).

**Recon (file:line at base 3e9a782):** deploys reference sources as image
refs only (`Request.Image` through `teploy deploy --image`,
internal/operation/build.go:106); the closest existing surface is the
manifest store's `GitReference{Repository, Revision, ManifestPath}`
(internal/manifest/store.go:41) — a bare URL string with no forge identity,
no credential scope, no delivery record. The only webhook code was
OUTBOUND alert delivery (internal/alert). teploy-cli already owns the
SERVER-SIDE inbound path end to end (`teploy autodeploy setup/serve`): C02
landed its admission ledger
(`/deployments/<app>/.autodeploy-ledger.jsonl`, ack-after-fsync, bounded
newest-wins queue, restart resume) and commit pinning (`PushCommit`:
checkout_sha preferred, tags/deletions/zeros/malformed pin nothing). Dash
therefore LAYERS ON TOP rather than duplicating: dash's webhook admits
DASH operations (manifest applies) with its own delivery ledger following
the same C02 disciplines; the CLI's listener and its ledger are untouched
(converging the two trigger paths is recorded C02 cross-repo scope).

**What landed — the identity model (new `internal/source` package):**

- Canonical identity = forge kind + normalized clone URL. Normalization
  (url.go): credentials/userinfo stripped BEFORE anything persists, scp
  (`git@host:path`) and `ssh://` forms folded onto the https form,
  `.git`/trailing slashes dropped, scheme+host lowercased with path case
  preserved for display, default ports dropped, http kept as a distinct
  identity, query/fragment/control chars rejected. The dedupe KEY folds
  full URL case (forges match owner/repo case-insensitively); forge kind
  is a separate axis — two forges with the same owner/repo, or two kinds
  over one URL, are two identities (the F03 lesson from teploy-ship
  docs/AUDIT_2026-09-21.md: bare owner/repo lookups returned a different
  forge's configuration). Stable ID = `src-<sha256(identity)[:16]>`, the
  fleet-envelope convention.
- Records under `<dataDir>/sources/<id>/` (data-dir store in BOTH backend
  modes, like manifests): `metadata.json` (0600, durable.Replace,
  DisallowUnknownFields, canonical-URL revalidation on load) carries
  identity, an as-of-added DefaultBranch snapshot, the CredentialRef
  (opaque scoped-token reference — never a token value; bound 128 chars,
  no whitespace), mutable DisplayName separate from identity, and the
  D01-convention degradation envelope (Degraded/DegradeReason/
  DegradeCheckedAt). The webhook secret lives in its own 0600 file,
  returned exactly once on create/rotate, never in any later read
  (pinned by test reading the raw metadata.json).
- Delivery ledger per source (`deliveries.jsonl`, append + fsync, torn
  tail dropped, mid-file corruption fails loudly, compacted at 2x the
  250-record retention): provider delivery id, normalized event, branch,
  authenticated commit, disposition (admitted/duplicate/ignored/degraded/
  superseded/refused) and reason. "Refused" deliveries deliberately do
  NOT join the seen index — the forge's retry re-runs admission instead
  of being swallowed as a duplicate (C02's rollback rule).

**What landed — webhook delivery identity (internal/server/sources.go):**

- `POST /hooks/sources/{id}` — unauthenticated by design (the signature
  is the auth), gate-allowlisted like /api/mcp outside sessions; verifies
  `X-Hub-Signature-256` (constant-time HMAC-SHA256 over the raw body) or
  `X-Gitlab-Token`. Unauthenticated deliveries are NEVER recorded (an
  attacker could spray fabricated delivery ids into the ledger) — 401 +
  log only. Delivery id from `X-GitHub-Delivery`/`X-Gitlab-Event-UUID`,
  else derived from the body digest so retries still dedupe.
- Authenticated deliveries: dedupe by delivery id (200 `duplicate`);
  non-push events, unpinnable pushes (tags/deletions/malformed — the CLI
  PushCommit rules, reimplemented in source.ParsePush), unwatched
  branches (as-of-added default-branch snapshot: a forge-side default
  change never silently retargets deploys) and degraded sources are
  RECORDED-and-ignored with the exact reason — never silently dropped.
  Deleted refs produce no commit pin, hence recorded-and-ignored.
- Forwarding rides the EXISTING D02 operation queue (no second queue):
  the delivery joins git-managed manifests whose `git.repository`
  canonical URL matches (transport+case-folded; an uncanonicalizable
  manifest repository fails the whole delivery loudly), then enqueues one
  `manifest_apply` per bound manifest carrying the CURRENT registered
  manifest revision (admission pins it — a moving branch cannot change an
  admitted build) plus new `Request.SourceID`/`SourceCommit` fields
  (additive, omitempty — old request hashes unchanged; they join the
  request hash so a new commit is new work and a replayed delivery
  converges), attributed to `Actor{kind: webhook, subject:
  source/<id>}` (its own idempotency namespace) under the delivery-
  scoped key `wh:<delivery>:<server>/<app>`. Admission refusals are
  recorded as refused without marking the delivery seen and answered
  429/503 so the forge retries.
- Reorder convergence: a newer delivery cancels the still-QUEUED
  operations its source admitted for the same target (ledger marks them
  superseded-by; the queued record resolves canceled per D02 semantics)
  and admits its own — C02's newest-wins on top of FIFO. The RUNNING
  operation is never interrupted (C02's deliberate posture); a
  ledger-failure retry is identified by its idempotency key and replays
  instead of superseding itself.
- API surface (administer.credentials class — payloads carry webhook
  secrets and credential refs, the registries/notifications precedent):
  GET/POST `/api/sources`, GET/PATCH/DELETE `/api/sources/{id}`,
  POST `.../verify` (runs the injected SourceCredentialVerifier; failure
  → source degraded with the exact reason, visible on every read;
  success clears it; nil verifier answers 501 explicitly — never a
  silent degradation and never a silent pass), POST `.../rotate-secret`.
  Route matrix extended in caps_test.

**TDD evidence:** internal/source tests (url/store/deliveries) written
compile-red first; internal/server/sources_test.go written against the
not-yet-existing API (compile red captured). All three mutation checks
verified red then restored: credential-failure swallowed (MarkCredentialState
neutered) → TestSourceRevokedCredentialDegradesVisibly fails on the missing
`degraded:true` envelope; delivery id ignored (DeliverySeen neutered) →
TestSourceWebhookDedupeAndReorderConverge fails (the duplicate delivery
admitted a second operation); supersede skipped → the same test fails
(superseded operation succeeded instead of canceled).

**Remaining D04 scope (next slices):**

- GitHub App flow (installation tokens, per-installation credential
  verification) and the production SourceCredentialVerifier (forge API
  calls per kind; today verify answers 501 without one).
- Builds FROM git: the admitted manifest_apply applies dash's registered
  manifest revision; a checkout-of-commit flow (clone at the pinned SHA
  server-side or via the CLI's autodeploy contract) is the actual
  git-build path — needs a CLI contract decision (which side checks out).
- PR preview lifecycle: status, access, expiry, secret isolation,
  cleanup, link back to the source review (C06 dependency); non-push
  events are currently recorded-and-ignored.
- Monorepo path filters via the CLI contract (the CLI's changed-file
  rule); private-repo credential USE (the scoped reference is stored and
  verified-but-unused; actual authenticated fetches ride the build flow).
- Delivery identity depth: per-forge timestamp freshness on HMAC
  (delivery-id dedupe bounds replay today), payload size beyond the
  1 MiB mutation cap (large push payloads 413 before the handler),
  GitLab X-Gitlab-Signature (SHA-256 variant) alongside the token
  header, and a UI surface (sources page, delivery history rendering).
- Convergence of dash-webhook vs CLI-autodeploy triggers for the same
  app (C02's recorded cross-repo remainder).

## Resolution log (D04 slice)

- 2026-09-23: first bounded slice landed as described above (working
  tree, uncommitted). Gates: `go vet ./...` clean; `gofmt -l` clean;
  `go test ./... -count=1` all 14 packages ok; `go test -race -count=1`
  on internal/source, internal/operation, internal/server ok; `make
  build` ok. Frontend untouched (no bundle change to node --check). No
  push performed.

## X02 S7 acceptance sweep — 2026-09-23

`scripts/x02-acceptance-sweep.sh` (this repo's executable harness, ADR §6
S7). Legs and evidence (exit 0, all PASS, non-vacuous):

| Leg | Package | Tests | Result |
|---|---|---|---|
| rename-operations | ./internal/operation | 4 (rename follows identity + retarget; same-name-different-id; vanished-id; retargetCommand guards) | PASS |
| rename-groups | ./internal/server | 3 (swap survival; stable-id binding; legacy fallback binding) | PASS |
| duplicate-names | ./internal/server | 11 (same-app-two-servers distinct; ambiguous removal refuses; fleet envelope set) | PASS |
| repeated-request | ./internal/operation | 3 (replay/conflict; principal namespacing; restart survival) | PASS |
| response-loss | ./internal/operation | 11 (restart reconciliation set; cancel-during-run; future-record read-only; version stamp) | PASS |
| rollback | ./internal/operation | 1 (repointed-target refusal — the A14 gate rollback relies on) | PASS |

Vacuous-match guard included. Re-run and paste fresh output here on any
contract change.

## X01 job-3 tail — dash CI decodes the pinned contracts corpus — 2026-09-23

New `contracts` job in `.github/workflows/ci.yml` (runs on push/PR and via
the release `validate` reuse, so a tag cannot ship without it):

- Pin: `ci/contracts.pin` records `cli_rev=c413685` / `corpus_rev=2`
  (MANIFEST revision table is the authority; rev 2 = c413685's contracts/).
  The job parses the pin, checks teploy-cli out at that SHA
  (sparse: contracts), and cross-checks the pinned corpus rev against the
  MANIFEST's table before anything else runs.
- Node leg: `ci/validate-contracts.mjs` (ajv 8.17.1 + ajv-formats 3.0.1,
  pinned in `ci/package.json` + lockfile): compiles EVERY schema (a schema
  that cannot compile fails the job even with no fixtures yet), validates
  every valid/ fixture, asserts every invalid/ fixture FAILS validation,
  and refuses any fixture file its expectation table does not classify
  (corpus growth must be a conscious pin+table update, never a silent
  pass). Never skips as success.
- Go leg: `TEPLOY_CONTRACTS_DIR` (set by the job) makes
  `internal/server/contracts_corpus_test.go` fail-closed on a missing
  corpus and drives the fixtures through dash's REAL decode paths:
  version-handshake + app-list via `cli.ParseJSON` (the MI gate:
  missing `machine_interface` = pre-MI legacy, never MI 0), app-list via
  `decodeAppListEnvelope`/`assertAppStatusComplete` (extracted from
  `readMachineApps`, behavior unchanged), the preview-state ambiguous
  fixture through the adoption-refusal contract (era stays legacy, id
  must NOT satisfy the canonical grammar, both candidate branches
  present). The existing `TestContractsObservationEnvelopeGolden` also
  un-skips under the env var, so the dash-produced goldens are diffed
  against the pinned corpus in the same job.

### Found by the job on first run (upstream: teploy-cli corpus, NOT fixed here)

The pinned corpus (rev 2) does not fully decode — three defects, all
teploy-cli-side (layer rule: dash must not patch around a corpus that
misrepresents the producer):

1. `contracts/schema/server-status-envelope.schema.json` does not compile:
   it `$ref`s `#/$defs/release`/`container`/`machineError` but defines no
   `$defs` at all (the defs live in the app-list schema). The schema was
   never compiled by anything before this job.
2. `fixtures/app-list-envelope/valid/mi1.json` fails its own schema and
   dash's decode: `previous_release.ports`, `processes`, `errors` (app and
   root) are `null`; the real encoder initializes every one of those to an
   empty slice (`teploy-cli/internal/cli/machine.go` collectAppList /
   collectAppStatus, unchanged since the pre-MI era) — the golden test
   constructed the DTO with zero values instead.
3. `fixtures/app-list-envelope/legacy/pre-mi.json`: same zero-value class
   (`errors: null`); real pre-MI encoders emitted `errors: []`.

Remedy (teploy-cli): initialize the collections in
`internal/cli/contracts_golden_test.go`'s fixture literals, fix the
server-status schema's defs, regenerate, bump the MANIFEST revision table,
and then bump `ci/contracts.pin` here in the same coordinated change. The
dash job stays strict in the meantime — that red is the job working.

Deferred with this slice: dash has no preview-state importer (previews are
CLI-side state; dash reads apps via envelopes), so the ambiguous fixture's
refusal is asserted at the decode/grammar seam above; when a preview
surfacing slice lands, its importer must route era=legacy+candidates
through explicit-binding refusal and extend
`contracts_corpus_test.go`.

## D05 bounded slice — templates as reviewed versioned packages + database-action distinction — 2026-09-23

Two commits (see log): the dash side of D05's template packaging, and the
database-action inventory. What landed, what is honestly NOT landed:

### Templates (dash side of the layer rule)

- `internal/templates`: the D05 manifest shape validated on dash's side —
  semver versions, required-secrets-must-be-declared-variables, duplicate
  names rejected, unknown additive fields tolerated (forward compat). An
  invalid entry fails the WHOLE catalog render (502): a catalog dash
  cannot validate is a dependency failure, not a shorter list.
- `/api/templates` renders version_state ("unversioned" for today's
  catalog — never an invented version), installed state (from dash's own
  succeeded template_install records) and upgrade info (from/to/notes/
  backup_scope from the package's own fields) when the catalog advanced.
- Version pinning on instantiate: optional `template_version` on
  `/api/templates/install`, enforced as admission-time equality with the
  catalog (409 + upgrade pointer on drift; 409 pinning an unversioned
  catalog; 502 fail-closed when unverifiable), recorded on the operation
  request (participates in the idempotency hash).

Deferred tails (dash cannot close them alone):

- **CLI-side pin enforcement (TOCTOU):** between dash's admission check
  and `teploy template install`'s registry fetch the catalog can still
  move — dash's pin is selection-truth, not fetch-truth. The real fix is
  a `template install --version`/digest flag in teploy-cli; until then
  the UI states exactly what the pin guarantees.
- **Catalog versioning itself:** the community catalog (useteploy/
  templates index.json) carries no version/architecture/upgrade-notes
  fields and no producer emits them; dash renders "unversioned" until the
  CLI-first catalog bump lands (templates repo AUDIT: useteploy__templates
  -01/-02 deferred items). Dash must not be the first mover on shape.
- **CompareVersions prerelease ordering** is lexical, not semver
  numeric-identifier order; documented in code, no versioned catalog
  exists to exercise it.

### Database actions (distinct operations, no pretending)

- `internal/server/dbactions.go` + GET `/api/apps/{server}/{app}/db-actions`:
  the five D05 classes (restart, version upgrade, credential rotation,
  data restore, destructive removal) each with support status grounded in
  the ACTUAL teploy-cli accessory surface (stop/start/logs/exec/
  verify-backup accept --app server-state mode; upgrade/backup/restore
  are cwd/teploy.yml-bound; no accessory restart, no credential rotation,
  removal is app-scope only). Unsupported classes render the exact
  remedy; none is wired to a closest-match command. Tests pin the
  no-pretend invariants (supported ⇒ command+dash action; unsupported ⇒
  remedy, no dash action, no confirmation) and pin the CURRENT surface
  (all five unsupported from dash today) so a flip is deliberate.
- Accessory stop/start in the UI got DISTINCT confirmations with their
  own blast-radius text (stop: data connection lost; start: cold start,
  no data change) — previously both ran with NO confirmation at all.

Deferred tails (CLI-side or later slices):

- The five classes' execution from dash awaits teploy-cli server-state
  modes (accessory upgrade/backup/restore with --app, an accessory
  restart, a rotation story, per-accessory removal). Data restore's
  non-destructive cousin is already wired via Restore Tests
  (`accessory verify-backup` scratch-container verification).
- D05 remainder beyond this lane: stacks service-dependency and
  persistent-volume consequences (D06-adjacent), worker/replica/scaling
  and maintenance-mode surfacing, storage/networking/history tabs — the
  full one-place resource page is the D05/D07 arc, not this slice.



## X02 S2 tail — dash decodes the MI-2 server list, both eras — 2026-09-23

Consumer side of the coordinated CLI contract bump (teploy-cli branch
`x02-server-list-reshape`, corpus rev 4): `server list --json` now emits
`{machine_interface: 2, servers[], observed_at}` and the bare
map-of-servers root is gone from the CLI's wire.

- `MaxSupportedMachineInterface = 2` (delegate.go). The central
  ParseJSON gate and the capability probe both fail closed on MI > 2
  with the upgrade remedy; the MI-2 handshake still lights the feature
  flags (token set unchanged by the bump — pinned by test).
- New `cli.DecodeServerList` (internal/cli/serverlist.go): decodes BOTH
  eras — envelope (machine_interface present → strict envelope decode;
  malformed is an error, never legacy fallback) and the legacy bare map
  (one-time deprecation log; per-call silent thereafter). Rides
  ParseJSON so the central MI gate refuses newer envelopes before any
  entry is interpreted. Records sorted by name; the S4 stable id
  (srv-<16hex>) arrives intact, empty on id-less legacy entries.
- Rewired decode sites: resolveServers (fleet), lookupServerRecord
  (registry edit read; also moved onto the injectable s.runCLI so the
  path is hermetically testable — same delegate semantics), and the
  /api/config/servers GET, which now DECODES and re-emits the bare-map
  shape: dash's frontend contract predates the CLI reshape and the UI is
  not touched in this slice (D07 owns it); the frontend never sees the
  CLI wire change. Empty fleet answers `{}` as before.
- CI: ci/contracts.pin → teploy-cli 28a42cd / corpus rev 4;
  validate-contracts.mjs gains the server-list-envelope row (valid =
  schema-validate, legacy bare map = decode-only, owned by the Go
  corpus tests).
- Evidence: internal/cli/serverlist_test.go (envelope MI-2 happy incl.
  id-less entry + sorting; bare map; empty fleet both eras; MI-3
  refused with remedy; malformed-envelope refusals; non-object/empty
  refusal); internal/server/serverlist_decode_test.go (fleet resolve of
  the envelope; /api/config/servers GET normalizes envelope → bare map
  and never leaks machine_interface to the frontend; discovery refuses
  MI 3 with remedy); corpus tests decode both server-list fixtures and
  the renamed mi2 handshake/app-list fixtures; existing bare-map stubs
  (fleet/machine/onboarding tests) now exercise the legacy branch
  unchanged. Gates: build/vet clean; `go test ./... -count=1` 16/16
  with TEPLOY_CONTRACTS_DIR at the pinned corpus (3 consecutive clean
  runs); node validate-contracts.mjs against rev 4 passes. Known
  transient: without TEPLOY_CONTRACTS_DIR the corpus tests fall back to
  the sibling main checkout (still rev 3) — expected until the train
  merges; CI uses the pin.

Not opened/closed here: A35 groups migration (server-scoped app refs)
still pending; the deprecation log is fire-and-forget by design (one
line per process).
||||||| 91d73a3
## D07 lane + D06/D08 tails — 2026-09-23

Branch `d07-d06-d08-tails` (off 91d73a3). Four slices; the misleading-
states audit result (before/after per view) is recorded below because it
is the P0 acceptance evidence.

**D06 tail closed — new OIDC principals minted on the legacy profile
(real defect, fix + tests):** `upsertOIDCPrincipal` wrote principal rows
with an empty `CapabilityProfile`, which resolves to the FROZEN pre-matrix
set — so every FIRST SSO sign-in minted a principal wider than its role
(a fresh viewer carried reveal.secrets + view.logs), the widening
direction the migration promise forbids. New rows now record `preset`
(mirroring `createUser`); existing rows keep their recorded profile.
`internal/server/oidc_caps_test.go` closes the third leg of the D06
matrix (local: caps_test.go; machine: internal/mcp/caps_test.go):
preset minting; allow/deny through the real middleware chain for
viewer/editor/admin SSO principals; legacy-principal persistence across
restart; username-claim rename keeps profile + capabilities and the live
session's matrix (rename neither widens nor narrows).

**D08 tails closed:**

- Runner half of the recreate race pinned
  (`TestRunCheck_RecreateDuringCheck_NoPhantomRowOrStolenBaseline`):
  delete + same-ID recreate while a check of the dead incarnation is in
  flight — phantom row, stolen baseline, and spurious alert all refused;
  ABA precondition (monotonic incarnation across recreate) re-asserted.
  Store half and restart-preservation were already pinned; not
  duplicated.
- Notification delivery failure surfaced in the UI: the outbox's
  per-monitor `delivery` object (status/attempts/exact last failure/
  next retry) now renders — an "Alert delivery" section in monitor
  detail and a list-level warning chip for failure-ish states only
  (retrying-with-attempts, dead-lettered; plain delivered is history).
  Backend was already exposing it; the UI was operationally silent.

**D07 P0 closed — misleading states (audit result, per view):**

| View | Before | After |
|---|---|---|
| Home (shortcuts) | failed load = "No shortcuts yet" + add button | error + Retry; refresh failure = stale banner (age + error) over kept data |
| Projects list | already had loadError + retry (the pattern the rest adopted) | unchanged |
| Project detail | per-fetch swallows → "No apps in this project yet" on dead API | partial failure named; full failure = error + Retry |
| App detail | failed read = blank below back link + toast | error + Retry; refresh failure = stale banner over kept data |
| Monitors | failed first load = "No monitors yet"; poll failures console.error only | error + Retry; poll failure = stale banner over kept list; generation guard on loads |
| Restore tests | same as monitors ("No restore tests yet") | same fix |
| Servers | dead /api/servers = "No servers configured" | error + Retry; fleet-unavailable stays additive (D01, no chrome) |
| Server detail | blank + toast | error + Retry |
| Templates | failed read = "No templates available" | error + Retry |
| Operations | failed first load = "No operations yet"; poll failure toast only | error + Retry; poll failure = stale banner; empty only after success |
| Operation detail | blank + toast | error + Retry |
| App partial observation | AppState.errors dropped — partial read painted complete | labeled alert with observation time + failed scopes |

Shared machinery: `withAsyncLoad` (four states: loading / error / empty /
stale; empty renders only after success). Regression test:
`frontend-test/async_states.test.mjs` drives the state machine per view
plus a template tripwire.

**D07 IA closed (incremental, no reskin):** nav grouped by task —
resource work (Home, Projects [was Deployments], Fleet [was Servers],
Activity [was Operations]) | service ops (Monitors, Restore Tests,
Templates) | Settings — with two separator rules and task titles on the
renamed links; page titles/back-links follow. Canonical URLs unchanged;
task-named aliases (/projects, /fleet, /fleet/:name, /activity,
/activity/:id) deep-link via ROUTES entries after the canonical ones, so
navigate() keeps one address space. Tabbed surfaces (app + server pages)
got tablist/tab/tabpanel + aria-selected + roving tabindex + arrow keys.
Test: `frontend-test/ia_routes.test.mjs` (aliases resolve, navigate
pushes canonical, popstate re-resolves, template tripwires).

**D07 exemplar:** app resource page general tab now answers in one
place — current + previous release, recent change (deployed_at, honest
when unrecorded), observation age (freshness of the answer, not a health
claim), partial-observation errors, deploy controls, recovery row
(rollback + deploy history + live logs + restore tests + env/KV
pointers). Existing panels unchanged; this is the pattern the other
resources migrate to. Test: `frontend-test/resource_page.test.mjs`.

**Gates:** `go build ./...`, `go vet ./...`, `go test ./... -count=1`
(16/16 ok), `-race` on server/monitor/mcp/caps/outbox ok, `node
--check` on both bundles, all 8 node component tests pass. NOTE
(pre-existing, not this lane): `gofmt -l` flags
`internal/server/observation_canonical.go` and
`internal/operation/manager.go` at the merge base 91d73a3 — CI's gofmt
step may fail on main independent of this branch; both files are X02-lane
territory, left untouched deliberately.

**Remaining D07 (later slices):** browser-harness tasks at real
desktop/mobile widths (repo has no browser harness; node component tests
are the ceiling today — real-browser receipts need a harness decision);
inherited-vs-local settings and Git-managed-vs-Dash-managed authority
indicators (needs the source/manifest authority model settled first);
drafts preservation beyond URL context (query params survive reload;
form drafts on navigation remain ephemeral); Settings tabs tablist
semantics; the other resource pages migrating to the exemplar.

**Remaining D06:** custom-capability editor UI (storage+API landed);
per-principal queue budgets (D02 remainder); OIDC claim→capability
mapping (design); operation records carrying the granted-at capability;
mid-stream SSE reauthorization (R60, deferred).

**Remaining D08 (unchanged from the D08 slice list):** restore-test
alerts still bypass the outbox; per-channel delivery accounting + payload
delivery ids; outbox journal onto the Store interface (Nucleus
alignment); capacity guidance in README; durable next_due_at (pass-7
A25 residual); A23/R35 single-transition redesign.

## Resolution log (D07 lane)

- 2026-09-23: branch d07-d06-d08-tails, commits d4cd4a4 (D06 fix+tests),
  34097d7 (D08 recreate race test), fc7cc6c (misleading states), 1846575
  (IA regroup), f83fab2 (exemplar + delivery UI). Gates as above. No
  upstream defects found this lane; no cross-repo reports owed.

## 2026-10-06 frontend follow-up (local patch, not published)

These IDs refer to the 2026-10-06 Dash/gateway/terminal audit, not the
older D05/D06/D09 feature-lane IDs elsewhere in this file. Base:
`60c15096aa619a9b53a573bd3719797650abc73e`.

- **D05 — implemented, component-tested:** operation detail observes the
  route ID through Retry / Back / Forward. Each load resets record/log/action
  state, closes the old stream, and advances a generation. Late loads, SSE
  callbacks/refetches, and retry responses cannot republish or redirect a
  newer route. Repeated actions are gated; route effects are released on
  destruction. Real-browser/Alpine lifecycle verification remains pending.
- **D06 — partially implemented:** Projects reads scoped app rows and server
  identities from the same `/api/fleet` observation, preserving bindings
  across rename and distinguishing reused names. It normalizes the wire
  `app` field into the card's `name`; legacy bare-name groups/projects keep
  their historical all-server meaning. Fleet lookup/all-server failures
  surface instead of presenting unknown membership as empty. The existing
  name-only DELETE is refused locally when it could remove another card's
  scoped binding or when several bindings match. **Open:** a backend route
  for removing one specific binding among several; project membership is
  still legacy bare-name; deploy auto-assignment remains legacy. No new
  backend API is assumed and the full D06 mutation gate is not closed.
- **D09 — implemented, component-tested:** restore enable/disable sends the
  eight explicitly allowed configuration fields, excluding Last* results,
  `delivery`, and future GET metadata. Both directions and refreshed enabled
  state pass against the strict-contract network stub. Actual Go HTTP/store
  persistence verification remains pending. The earlier monitor-toggle
  claim was withdrawn; no monitor path was changed.

Verification: all nine existing Node frontend files plus nine added
regression cases pass (18 reported tests, zero failures). The nine new
cases fail against the untouched base scripts. `node --check` passes for
both edited bundles. Tests use the repository's existing zero-dependency
DOM/Alpine/network-stub convention; they are not a rendered-browser or Go
integration result. No backend changes, dependency installation, push,
merge, or deployment were performed. Browser execution and Go checks remain
separate gates; the pre-existing backend CI failures are not resolved here.


## 2026-10-07 implementation reconciliation (unpublished working tree)

This addendum supersedes stale open claims above; October D01–D20 are
separate from the historical programme IDs with the same labels.

October findings: D01/D03 capability enforcement covers alternate admission
and operation output; D02/D11 JSONL tails are durably repaired before append;
D04 MCP enforces source-owned environment authority. D05/D09 frontend fixes
are retained and D09 now has actual HTTP/store coverage. D06 now has scoped
backend group/project deletion (`server_id`, or explicit `legacy=1`), scoped
project membership, and scoped deploy assignment. Ambiguous bare deletions
return conflict. D07 joins cold fleet refreshes and rejects invalidated
observations. D08 KV tests use the injected capability probe. D10 returns
persisted restore scheduling/results. D12 keeps restore alerts in the durable
outbox after notification settings changes. D13 preserves future-version
records/journals byte-for-byte and disables recovery/retention writes; D14
retains read-only history/SSE while refusing mutations. D15 normalizes both
server envelope eras and refuses unknown versions. D16 handles tiny event
budgets. D17 permits secret replacement when no secret exists. D18 raises
the container shutdown allowance to 180 seconds. D19 requires trusted SSH
host enrollment. D20 preserves refreshed shortcut state and ETag on conflict.

Historical tails implemented here: custom capability editor, configurable
per-principal live admission budget, live SSE grant/epoch/session checks,
restore incarnation CAS in file and pgwire stores, context-canceled restore
resolution/verification, and sealed monitor/restore scheduler reloads after
Stop. Older per-channel outbox/scheduling deferrals above were already
implemented in code and are not outstanding defects. The outbox remains a
local durable journal in both store modes by deliberate current contract.

Validation includes Go build/vet/unit/race, Node component tests, pinned
contract schemas/decoders, real PostgreSQL restore persistence/CAS, and
immutable CLI template consumer fixtures. Rendered browser acceptance and
live target install/migration/backup/restore remain separate acceptance
gates. No deployment, commit or release is claimed. GitHub App credential
verification and authenticated git-build/preview journeys remain actual
feature work; the nil verifier still returns 501. This addendum does not
claim those historical feature journeys exist.

## 2026-10-07 historical D04 source journeys (r2, unpublished)

The nil production verifier, unused private-repository credentials and
attribution-only SourceCommit omissions above now have implementation:
operator-owned named provider scopes, bounded remote repository/content access
verification, real GitHub App JWT/installation token exchange and rotation,
authenticated immutable checkout, and CLI-backed same-repository App PR preview
build/close/expiry journeys. The Sources page exposes verdicts, deliveries,
immutable heads and live CLI preview state. Preview policy excludes production
environment/secrets/accessories/volumes, and requires explicit access/TTL.

This is historical programme D04, not October D04's already implemented MCP
source-owned environment protection. October D01–D20, R60, F037/R37 and R47/R38
remain retained. C02 trigger convergence and C06's CLI-owned lifecycle still
have their own acceptance/ownership. Monorepo manifest-directory selection is
implemented, including conservative changed-file filters matching the existing
CLI autodeploy.paths grammar. Provider-specific webhook freshness beyond
GitHub PR lifecycle timestamps, GitLab signature variants, and source admission
convergence with a separately configured CLI listener remain explicit residues.
Current CLI previews support container port 80 only; Dash refuses other preview
ports pending the owning CLI change. No CLI patch or release is made here.

Focused actual Go provider-process/Git/server tests and Node component checks are
recorded separately from the predecessor's complete validation. Full final-byte
Go/race/build/vet/contracts/PostgreSQL/CLI-consumer reruns remain capacity-gated.
Real credentials, live target journeys, rendered browser, WordPress migration
and actual Nucleus execution remain acceptance gates. The templates CLI pin
remains its honest old immutable commit until a corrected public commit exists.

CLI receipt qualification from independent review: the `176e5da5…` source
snapshot is historical test evidence with nine material objections, not a final
release candidate. CLI fix-r3 is active. Current integration requires the revised
immutable receipt and final consumer reruns; PlanRecord2/env_literal stay additive.

## 2026-10-07 r4 source correction and retained acceptance

R3-01 runtime package declarations now include Git, rsync and OpenSSH in both
images. R3-02 admission checks live forge heads/PR chronology and durably records
intent before queue replacement; this is local admission, not shared publication
convergence. R3-03 stores stable server/app/PR ownership and admitted policy
independent of manifest bindings. Cleanup/expiry/source deletion fail closed
and retain ownership until the accepted CLI supplies atomic generation fencing
and authoritative absence replay. Legacy sources require a former-target census.
R3-04 seals every source refresh continuation and once-only secret to component
lifetime and selection. R3-05 watches project/server route identity with response
and action guards. R3-06 extracts env and env_literal aliases/merges with strict
malformed-authority refusal. R3-07 adds an actual production-wrapper test seam,
immutable Git fixtures, build receipt/rotation/policy checks and hook suppression.
Webhook principal-budget refusals now return 429.

Final frontend and template structural checks are recorded privately. Newly
authored Go regressions are uncompiled under the shared Go-slot hold; earlier
full Go/race and 24-Node receipts remain historical. The common D04/C02 CLI
trigger wire is being implemented by its owning lane; provisional types and
reserved capabilities are not consumed or advertised here. The 544 source
snapshot and older 176 snapshot are historical; no public CLI/image repin is
made without accepted producer artifacts and final consumers. PlanRecord2,
env_literal, volume_ownership and ConfigDigest/ManifestSHA256 separation stay
required. Native Nucleus, real provider/Git/build/preview, both runtime images,
rendered browser and all catalog install/restore/WordPress migration gates remain.

## 2026-10-07 r6 push-admission repairs (R5-01/R5-02, unpublished working tree)

The r5 review required two push-admission changes; both are implemented on the
frozen r4 tree (seals re-verified before work: both complete-patch digests, HEADs,
porcelain inventories and recomputed candidate digests match the r4 receipt;
templates' 11 dirty paths untouched).

R5-01 — ParsePush now decodes the explicit "deleted":true marker and honors it
before commit selection, for both the after and checkout_sha forms, matching
teploy-cli's autodeploy contract (explicit false still pins; strict single-frame
parsing and the null/zero/tag/full-SHA rules are unchanged). A signed deletion can
no longer become deploy intent just because a recreated live ref happens to sit
at the payload's SHA: the handler now refuses it at classification, records an
honest ignored delivery, admits nothing and leaves queued work and the push
watermark alone, before and after a store restart. Reverting only this repair
makes the new signed-handler fixture admit an operation, which is the defect
demonstrated.

R5-02 — generic PushHead no longer folds every ls-remote problem into
ErrStaleAuthority. A failed, canceled or bounded-output gitRun (including the
flattened --exit-code no-match exit, from which absence cannot be distinguished)
returns a retryable unavailable error, so the handler answers 503 without
recording any seen delivery; the same delivery id therefore re-runs admission
on retry instead of answering duplicate. A new classifyLsRemote step requires a
well-formed advertisement of exactly the watched ref before any mismatch may be
called stale; malformed output is an invalid observation and stays retryable.
Genuine observed mismatches remain durable ignores. The signed-handler fixture
drives the production fallback (resolveSourceAccess -> Access.PushHead) against
a real local git smart-HTTP advertisement server: unreachable transport refuses
retryably with no ledger entry, a proven newer head is ignored, and the healed
transport admits the very same delivery id. Reverting only this repair makes
that fixture record an ignored delivery and swallow the retry.

New coverage: parser table rows for the deletion marker; TestPushHeadGeneric
AuthorityClassifications (real transport: unreachable, canceled mid-flight,
garbage response, no-match advertisement, valid match, proven mismatch, plus a
malformed-shape table); TestSourceWebhookDeletionMarkerNeverAdmitsDeployIntent;
TestSourceWebhookPushAuthorityFailureStaysRetryable. Validation: go build/vet
green across the repo; node --check on all shipped frontend JS; 51/51 frontend
component tests; full go test shows NO new failures versus the frozen r4 base.

Two facts surfaced by finally compiling and running the frozen tree's Go (r4/r5
had left final Go uncompiled): the earlier "4 pre-existing TestAppKV failures"
do not reproduce at this base — every TestAppKV test passes here; and
internal/server carries five latent failures already present in the sealed r4
tree itself (TestSourceDelete, TestSourceOwnershipOutlivesBindingAndRetention,
TestSourcePRChronologyBeforeSupersedeAndRestart, TestSourcePullWebhookPins
InstallationHeadAndLifecycle, TestSourceQueueUsesProductionWrapperSeam). All
five are older expectations colliding with the deliberate legacy-census /
former-target fence ("source predates durable preview ownership...", "registered
project bypass"); they fail identically with and without r6, and the fence is
not weakened to turn them green. Reconciling those tests with the fenced
lifecycle LANDED 2026-10-07 (test-only; see the test-reconciliation section
below); the other r5 followthrough stays open. The CLI provenance
contract (repository_id compact string, clone-locator fallback) remains
representation-confirmed only; its producer/consumer engineering is still open
and untouched here. No commits were made; the tree stays dirty for the
orchestrator.

## 2026-10-07 test reconciliation — five latent r4 fence collisions closed

The five latent internal/server failures recorded in the r6 note above are
reconciled to the fenced lifecycle semantics (test-only change; no production
code touched, the fence is untouched and still fails closed):

- TestSourceDelete asserts the fenced refusal — DELETE answers 409 "source
  predates durable preview ownership; former-target audit and fenced
  reconciliation required before deletion" — and that the refusal leaves the
  source fully present (GET 200; the webhook endpoint answers 401 to an
  unsigned delivery instead of the 404 a deleted source's hook would).
- TestSourceOwnershipOutlivesBindingAndRetention asserts that preview target
  enumeration refuses behind the census fence both before AND after retained
  ownership is on record (deleting the manifest binding cannot manufacture a
  census), while the unfenced ownership machinery keeps its coverage:
  cleanupOwner resolves the renamed server by retained stable ID and refuses
  the reused alias, deletion stays refused across a store restart, the
  retained policy manifest still renders, and unknown stable identities fail
  closed.
- TestSourcePRChronologyBeforeSupersedeAndRestart asserts the fenced admission
  contract end to end: a trusted synchronize delivery is refused 400 with
  "former-target preview census required before new admission"; the refusal is
  recorded refused (never seen), so replaying the same delivery id re-runs
  admission instead of answering duplicate (the C02 rollback rule); the
  refused delivery's watermark still orders chronology (older update ignored
  as stale; equal timestamp with another SHA ignored by provider authority);
  a closed delivery fails the ownership enumeration retryably (503 surfacing
  the fence error); the watermark AND the fence survive a store restart;
  failed lifecycle persistence answers 503 without corrupting durable state;
  no source operation is ever admitted and the unrelated queued blocker still
  executes.
- TestSourcePullWebhookPinsInstallationHeadAndLifecycle keeps the installation
  authority assertion (wrong App installation recorded-and-ignored) and
  asserts the trusted installation's delivery is refused 400 with the census
  error, with same-delivery-id replay re-running admission (not duplicate).
- TestSourceQueueUsesProductionWrapperSeam keeps the exact no-bypass pin but
  compares against the symlink-RESOLVED checkout root: source.ProjectPath
  fences escaping roots via filepath.EvalSymlinks, so the wrapper's
  --project-dir is the resolved workspace path (the macOS /var vs
  /private/var distinction made the old raw-string comparison fail).

Reconciliation rationale, verified before rewriting: the census flag is
structurally un-clearable in the sealed tree — Lifecycle loads default
legacy_audit_required=true, the field is omitempty so SaveLifecycle can never
persist false, and Create's initial record omits it too — so every source
(legacy or fresh) stays fenced for PR admission, preview enumeration and
deletion until the accepted-CLI census/reconciliation path exists. Seeding a
"completed census" in tests would test a state production cannot reach or
even retain across one watermark save; the tests therefore assert the fenced
behavior itself.

Gates (working tree, uncommitted): gofmt clean; go build ./... and go vet
./... clean; go test ./... -count=1 all 17 packages ok; the five reconciled
tests also pass under -race; node --check on all three shipped frontend
bundles; node --test frontend suite 51/51 (baseline). Production code
untouched (git diff: four _test.go files). No commits were made; the tree
stays dirty for the orchestrator.

## 2026-11-11 navigation and UI rework (branch nav-rework)

Supersedes the D07 nav description above. The header is seven
destinations — Home, Apps, Servers, Monitoring, Backups, Activity |
Settings — and the pages that had their own slot are tabs: Monitoring
(Uptime /monitors, Domains /domains, Alerts /alerts), Servers (Servers,
Cleanup /cleanup; a server's report is its Cleanup tab), Apps (Apps,
Templates), Backups (Coverage, Setup, Restore tests), Settings (+
Integrations, Git sources). Every old URL and alias still resolves to the
page and tab it moved to (ROUTES entries may carry fixed params); app,
server, Backups and Settings tabs are in the URL as ?tab=. Home is a status
page. One confirm dialog replaces every browser confirm()/prompt(). The
nav collapses below 900px (re-measured; frontend-test/header_layout).
Two small backend additions: /api/cleanup rows carry the audited disk
line, /api/monitors carries each monitor's last_check.

Left as they were, deliberately: the Cleanup destructive-fix and backup
restore typed-name dialogs keep their own markup (same pattern as the
shared dialog; their flows are covered by existing tests). The sources
"UI surface" item under the webhook remainders above now has a table,
detail, delete and delivery history; the per-forge freshness items stay
open.

### Dash staging SSH and CLI bootstrap

Administrator-enrolled host keys replace A17/A30 first-use enrollment in
Dash. The deployment template now mounts the key and trust store read-only,
and both Dockerfiles verify the CLI against pinned archive digests.
See [SSH trust and service keys](docs/ssh-trust.md).
