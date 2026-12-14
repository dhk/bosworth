# Bosworth MVP v0.1 — design baseline

**Status:** Proposed. The owner answered all decisions on 2026-12-12 (§16.1), with changes to D8, D9 and D11 and two additions: D16 (actor manifests) and D17 (work packs). Becomes the MVP authority only after owner approval and merge.
**Date:** 2026-12-12
**Request UUID:** `7e6b9c24-31d8-4a5f-9e72-b8c4d0f136a9`
**Response UUID:** `08e95798-2be7-41e7-9e2a-9cd323dc31f1`
**Supersedes:** nothing. Refines the [MVP development handover](../handoffs/bosworth-mvp-development.md) into contracts.
**Does not authorize:** implementation, merging, deployment, credentials, live-data access or spending. Section 16 lists the decisions that need the owner.

## 0. Product promise

> From an existing AI client, recover my work across systems, explain its
> current state with evidence, and identify the next action or manual
> intervention.

Bosworth v0.1 is a remote MCP server that an existing AI client (Claude first)
connects to with real OAuth. It reads three sources the owner already uses —
Google Drive (knowledge), Todoist (coordination) and GitHub (engineering) —
through scoped, read-only credentials, and returns evidence-backed answers:
what work exists, where its pieces live, what state each piece is in now, what
changed, and what a human still has to do.

Everything in this document is a design. Nothing here has been built or run.

## 1. Use cases

| ID | The owner says, in an existing AI client | Bosworth returns |
|---|---|---|
| UC1 | "What happened with request `6e8f2b9a-…`?" | The work item, every linked artifact across Drive/Todoist/GitHub with source links, and each artifact's live state. |
| UC2 | "Where did the Experiment 005 auth work get to?" | Candidate work items ranked by evidence; exact identifiers outrank title matches; ambiguity stays visible. |
| UC3 | "Get me back into this so I can continue." | A bounded resume packet: current state, open loops, next action, citations, exclusions. |
| UC4 | "What needs me?" (for one work item) | Manual interventions with evidence: PR awaiting review, failing CI, task assigned to the owner, missing returned deliverable, source needing reconnection. |
| UC5 | "What can you reach, and what's broken?" | Capabilities, connection status, last check, and the exact step to fix a broken connection. |

## 2. Scope and non-goals

### In scope

- Remote MCP server over HTTPS (Streamable HTTP), real OAuth via an established issuer, server-enforced identity, membership and per-operation permission.
- Five read-only MCP tools (§7).
- Read-only adapters for Drive, Todoist and GitHub, limited to owner-approved scopes (§6).
- Durable store for work items, source references, artifact versions, evidence-backed relationships, an append-only journal and audit records (§8–§10).
- Deterministic context assembly (§11).
- Actor manifests driving routing, plus the capability and connection registry (§12, decision D16).
- One-owner pilot, with tenant isolation in code and tested against a second synthetic tenant.

### Not in scope for v0.1

- A bespoke iPhone (or any) client. Existing AI clients remain the interface.
- Any write to Drive, Todoist or GitHub. No merge, deploy, comment, task completion or dispatch.
- Arbitrary endpoint onboarding, MCP aggregation of third-party servers, team marketplace, billing, admin UI, enterprise provisioning.
- Whole-history scraping, general semantic memory, embeddings, automatic learning.
- Model calls inside Bosworth. The client model reads the question and picks the tool; inside Bosworth, routing is by rules over actor manifests, and routing misses are logged so a model can be reconsidered from evidence (decision D11).
- Capture of conversation transcripts. The originating transcript of a work item is reported as unavailable unless a source holds it.
- Guaranteed lifecycle instrumentation of AI surfaces. That remains the separate [Session Event Registry v0.1](session-event-registry-v0.1.md) experiment (§3.2).

## 3. Relationship to existing documents

### 3.1 Phase 1 primitives, narrowed

The README lists six Phase 1 primitives. v0.1 implements each only as far as work recovery needs:

| Primitive | v0.1 meaning | Not in v0.1 |
|---|---|---|
| Capability Registry | A static, reviewed manifest of three read capabilities plus live connection status | Discovering or installing new endpoints |
| Session Store | Explicit work-item and source references; a client session is never assumed to be a work item | Observing client sessions |
| Journal | Append-only, idempotent record of what Bosworth itself observed and did | Invented or inferred activity |
| Memory | Owner-asserted decisions, commitments and open loops, entered through the operator CLI | Automatic learning or belief formation |
| Artifact Registry | Stable source identity, observed versions, canonical designation and evidenced lineage | Universal semantic drift detection |
| Context Assembler | Deterministic, cited, budgeted resume packet | Changing a client model's native memory |

### 3.2 Session Event Registry v0.1

The lifecycle registry stays a bounded, metadata-only instrumentation experiment. It is **not** a prerequisite for recovering explicitly linked work, and its no-transcript privacy contract is unchanged. A logical work item is identified by owner-supplied identifiers (request UUIDs, links) and source records, never by an MCP transport session or a client conversation ID.

### 3.3 September feasibility brief

The [feasibility brief](../research/2026-09-20-bosworth-feasibility-brief.md) recommends a governed, team-oriented capability control plane for organizations. v0.1 does **not** adopt that positioning. It adopts from the brief only: start deterministic, explainable routing, evaluation as a release artifact, and explicit identity and approval models. The brief stays as research.

### 3.4 Wyatt

[Wyatt](wyatt.md) is a possible later research-publishing capability with GitHub write access. It is not a dependency of v0.1 and nothing here assumes it exists.

### 3.5 Experiment 005

[Experiment 005 PR #103](https://github.com/dhk/computational-experiments/pull/103) proves, against a **fake verifier** in in-process tests, an application-owned authorization pattern: principal = `(issuer, subject)`, membership read on every request, a `TenantScope` capability that only `authorize()` can mint and that the data layer requires, one generic denial message, one audit event per decision, and refusal of unregistered verifiers outside tests. v0.1 reuses those **concepts and tests** (decision D14 covers the code). It is not evidence of real OAuth, network behaviour, client interoperability or production security, and v0.1 does not depend on that experiment's later milestones.

## 4. Architecture

```text
 Existing AI client (Claude first)
        │  HTTPS, Authorization: Bearer <AuthKit access token>
        ▼
 ┌─────────────────────────── Bosworth (one process) ───────────────────────────┐
 │ Transport: official MCP Python SDK, Streamable HTTP, stateless, JSON responses│
 │ Inbound auth: JWT verifier (JWKS) → AccessToken(resource=checked aud)         │
 │ Policy: Principal(iss, sub) → membership → TenantScope(op)  [fail closed]     │
 │ Tools: find_work · get_work_trail · assemble_context ·                        │
 │        list_capabilities · get_connection_status                              │
 │ Core:  Resolver (work trail) · Artifact registry · Assembler · Interventions   │
 │ Store: SQLite (WAL) — tenants, memberships, work, sources, versions,          │
 │        relationships, observations, journal, audit, connections               │
 │ Vault: provider credentials, AES-256-GCM, key from host secret store          │
 │ Actors (manifest + read-only adapter, egress allowlist): Drive·Todoist·GitHub │
 └───────────────────────────────────────────────────────────────────────────────┘
        │ outbound, Bosworth's own scoped credentials (never the inbound token)
        ▼
 Google Drive API · Todoist API · GitHub REST API
```

**Stack (recommended, recheck versions in PR 1):** Python 3.12; `mcp` Python SDK pinned exactly (2.3.0 is the latest on PyPI as of 2026-12-12 and is past the 2.0.0–2.1.1 advisory [GHSA-w4fh-qvv9-3v23](https://github.com/advisories/GHSA-w4fh-qvv9-3v23)); `PyJWT` with its JWKS client for token verification; `httpx` for outbound calls; `cryptography` for AES-GCM; SQLite via the standard library; `uv` with a committed lockfile; `pytest`, `ruff`. No ORM and no web framework beyond what the SDK brings.

**Operator CLI (`bosworth admin …`)** runs on the host, not over MCP: migrate, add member, connect/disconnect a source, seed a work item from a bootstrap file or link list, record an owner decision, export, delete, backup, restore. Keeping seeding and administration off the MCP surface keeps every MCP tool read-only (decision D10).

**Deployment (recommended, decision D4):** one process under systemd on the owner's always-on Linux host, published over HTTPS by Tailscale Funnel. Single instance; SQLite is acceptable because there is one writer process. Moving to a managed host is a later decision driven by availability needs, not by v0.1.

*PR 5 note:* Funnel serves only the `ts.net` name on ports 443, 8443 and 10000, and lobster already publishes other services there. Bosworth therefore shares port 443 under the path `/bosworth`, which Funnel strips before forwarding: the public MCP URL is `https://<host>.ts.net/bosworth/mcp` and the process serves `/mcp` on `127.0.0.1:8471`. The 401 challenge then advertises the metadata inside the mount (`…/bosworth/.well-known/oauth-protected-resource`), because the RFC 9728 root location may belong to another service; the root location is still served for a proxy that forwards it. Steps, backups, restore, rollback and revocation are in [docs/runbook.md](../runbook.md); unit files are in `deploy/`.

## 5. Inbound authorization (client → Bosworth)

### 5.1 Issuer and registration

- **Issuer (decision D2):** WorkOS AuthKit as the OAuth 2.1 authorization server. Bosworth is a resource server only; it implements no authorization server and no custom cryptography. AuthKit issues JWT access tokens verifiable against its JWKS, supports Client ID Metadata Documents (CIMD, off by default, enabled in its dashboard) and Dynamic Client Registration (DCR), and binds `aud` to a registered resource indicator ([WorkOS MCP docs](https://workos.com/docs/authkit/mcp)). Sign-in: Google social login, owner account only for the pilot.
- **Registration:** enable CIMD and DCR. Claude uses CIMD when the authorization server advertises `client_id_metadata_document_supported: true` and `none` in `token_endpoint_auth_methods_supported`, otherwise DCR ([Claude connector authentication](https://claude.com/docs/connectors/building/authentication)). The MCP 2026-07-28 authorization spec makes CIMD the SHOULD and marks DCR deprecated but allowed ([spec](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)).
- **Redirects** to allow at the issuer: `https://claude.ai/api/mcp/auth_callback` (Claude web, Desktop, mobile) and port-agnostic loopback `http://localhost/callback` and `http://127.0.0.1/callback` (Claude Code).
- **Resource indicator:** the canonical server URL, `https://<host>/mcp` (or `https://<host>/<mount>/mcp` behind a path-stripping proxy, §4), no trailing slash. Configured once; the same string is `resource` in protected-resource metadata, the expected `aud`, and `AuthSettings.resource_server_url`.

### 5.2 Discovery and challenges

- `GET /.well-known/oauth-protected-resource` (and the path-suffixed form) returns `resource`, `authorization_servers: [<AuthKit issuer>]` (one entry; Claude uses only the first), `scopes_supported: ["bosworth:read"]`, `bearer_methods_supported: ["header"]`. No tenant, source, capability or account detail.
- Unauthenticated or invalid-token requests to `/mcp` get `401` with `WWW-Authenticate: Bearer resource_metadata="…", scope="bosworth:read"`. Claude requires the 401; it ignores `WWW-Authenticate` on a 200.
- A valid token lacking `bosworth:read` gets `403` with `error="insufficient_scope"`, `scope`, and `resource_metadata`.
- Tokens are accepted only in the `Authorization` header, never in a query string.
- `offline_access` is not listed by Bosworth; refresh tokens are between the client and AuthKit.

### 5.3 Token verification (fails closed)

Every request to `/mcp` is verified before any tool runs:

1. Parse header; reject if absent or not `Bearer`.
2. Signature via AuthKit JWKS; algorithm allowlist `RS256` only (no `none`, no HS*); `kid` required.
3. `iss` equals the configured issuer exactly (string comparison, no normalization).
4. `aud` contains the configured resource URL exactly; `AccessToken.resource` is set from that checked value, and the SDK's `validate_token_resource=True` is on.
5. `exp` in the future, `nbf`/`iat` not in the future, 60 s leeway.
6. `sub` present and non-empty. If present, `typ` must be `at+jwt` (RFC 9068). Issuer-specific rule: reject tokens whose `sub_profile` is `ai_agent` (WorkOS documents that agent tokens share the issuer).
7. Scope claim contains `bosworth:read`.

JWKS handling: cache keys; on an unknown `kid`, refetch at most once per 60 s; if the fetch fails or the key is still unknown, deny. Verification errors return 401 with no detail beyond the standard challenge. The verifier type must be registered; startup with an unregistered verifier, a test-verifier flag, a missing issuer/resource/audience, or non-HTTPS resource URL in `production` mode exits non-zero (pattern from Experiment 005).

### 5.4 Principal, membership and permission

- **Principal** = `(iss, sub)` from the verified token only. Never from email, display name, headers, tool arguments or prompts.
- **Membership** rows map a principal to a tenant with a role. v0.1 roles: `owner` (all read operations). Operations: `work:read`, `context:assemble`, `capabilities:read`, `connections:read`.
- **Tenant selection:** tool arguments may carry `tenant_id`; it is untrusted. If omitted and the principal has exactly one membership, that tenant is used; if more than one, the call is denied with `invalid_argument` asking for `tenant_id` (no tenant list is disclosed).
- `authorize(principal, tenant_id, operation)` reads membership live on every call, emits exactly one audit event, and is the only way to mint a `TenantScope`. Every store query and every adapter call takes a `TenantScope`, not a bare tenant ID. Caches are keyed by tenant and populated only through a scope.
- **Denials** return one generic `access denied` message whatever the cause (not a member, wrong tenant, object in another tenant, object absent). The reason goes to the audit record only.
- **Revocation exposure:** removing a membership denies the next request even with the same token. It does not revoke the token at the issuer. AuthKit access tokens default to a 5-minute lifetime; refresh tokens are revoked at AuthKit (runbook step). This window is documented, not hidden.

## 6. Outbound authorization (Bosworth → sources)

Bosworth holds its own credentials for each source, separately from the inbound token, which is never forwarded anywhere. An existing ChatGPT or Claude connector to Drive/Todoist/GitHub is not reusable by Bosworth.

| Source | Recommended credential (decision) | Scope | Pilot allowlist (set per tenant when the pack is enabled, §12.1) | Known limits to verify |
|---|---|---|---|---|
| GitHub | GitHub App owned by the owner, installed on selected repositories; app private key in the host secret store; one-hour installation tokens minted per use (D9) | Checks, Contents, Issues, Metadata, Pull requests: read (Checks replaced Actions in PR 8: check runs need it, and nothing reads Actions) | `dhk/bosworth`, `dhk/computational-experiments` (installation repositories) | Search API rate limits for installation tokens (30 searches a minute) |
| Todoist | Owner's personal API token (D8). The token itself is full read-write; Bosworth's adapter issues read requests only (HTTP GET, plus read-only sync/search endpoints named in the actor manifest), enforced in code and tested | Read in code | Agent Coordination project only | Token grants write access if leaked: encrypted in the vault (D6), scrubbed from logs, rotated from Todoist settings if exposed. Adapter test asserts no non-read method or endpoint is ever called. |
| Google Drive | Service account, granted Viewer on one pilot folder the owner shares with it (D7) | `drive.readonly` on the service account; effective access is only what is shared | The pilot folder | Owner must place or share the relevant briefs and findings there. Alternative user OAuth is in D7. |

Rules for all adapters:

- **Egress allowlist:** `www.googleapis.com` (and Google token endpoint), `api.todoist.com`, `api.github.com`. No other host is ever contacted. Links found in content are parsed into provider-native IDs and then fetched through the adapter's own API URL builder; a raw URL from content is never fetched. Cross-host redirects are not followed.
- **Bounds:** connect and read timeout 10 s per request; at most 2 retries with jittered backoff on 429/5xx only, honouring `Retry-After`; response size cap 2 MB per request; per-tool deadline 25 s, after which the tool returns what it has as a partial result.
- **Rate limiting:** a per-tenant, per-provider token bucket below each provider's published limits.
- **Untrusted content:** text fetched from any source is data. It is never interpreted as instructions by Bosworth, and the packet labels quoted strings as source text.
- **Credential lifecycle:** connect (operator CLI), status check (cheap authenticated call, e.g. GitHub `GET /app/installations/{id}` with the app's JWT (an installation token cannot call `GET /user`; the installation's account login is the account boundary), Todoist `GET /user` (its `id` is the account boundary, and the "owner" that intervention rules compare with), Drive `files.get` on the pilot folder), reconnect, disconnect (delete stored credential, mark connection `revoked`, drop that connection's cached observations from freshness so they show as stale). Expiry dates are tracked and surfaced by `get_connection_status` 14 days ahead.

#### As built in PR 8 (GitHub)

- **Stored credential:** three parts on standard input to `connect`: the app ID (or its client ID), the installation ID, then the private key PEM. `connect` refuses a credential of the wrong shape before storing it, naming the part that is wrong and never its value.
- **Tokens:** on use the adapter signs a JWT (RS256, issued 60 s back, nine-minute lifetime), reads the installation, and mints an installation token for only the pack's repositories that the installation's account owns, asking for read on each of Checks, Contents, Issues, Metadata and Pull requests that the installation has. A token GitHub returns with any permission other than `read` is refused and never used. Tokens are cached in memory per tenant, connection, credential and allowlist, refreshed 5 minutes before expiry, and minted once more on a 401.
- **One POST:** the egress client still allows only GET and HEAD, plus `exchange`, a POST to the single URL the manifest's new `credential.token_url` names (an anchored `^https://…$` pattern). For GitHub that is `/app/installations/{id}/access_tokens`.
- **What it reads:** pull requests, issues (an issue number that is a pull request reads as the pull request) and commits, plus one page (100) of comments for identifiers and one page of check runs for the `checks` rollup. A bare commit SHA is looked for in each pack repository. `search` is `GET /search/issues` for the text as a quoted phrase, with `repo:` qualifiers for the pack's repositories; a hit GitHub returns from any other repository is dropped. A search that read nothing before a timeout reports the source as `failed`, not `partial` (AT-D12).
- **Search budget and hit errors:** GitHub allows an installation 30 searches a minute apart from its other reads, so searches draw on their own budget per connection (24 a minute, bursts of 6); past it the source reports `rate_limited` and nothing is sent. A hit that has gone since the search is dropped; a hit GitHub refuses to read (401 or 403) fails the search as `needs_reauth`; a hit that reads badly makes the answer `partial`.

#### As built in PR 9 (Google Drive)

- **Stored credential:** the service account's JSON key file, as Google Cloud downloads it, on standard input to `connect`. `connect` refuses it unless `type` is `service_account`, `client_email` is a service account address, `private_key_id` is present and `private_key` is an RSA key, naming the part that is wrong and never its value. The file's own `token_uri` is ignored; the token endpoint is fixed.
- **Tokens:** on use the adapter signs a JWT (RS256, `kid` the key ID, issuer the service account, audience `https://oauth2.googleapis.com/token`, scope `drive.readonly`, one-hour lifetime) and swaps it at that endpoint, the manifest's `credential.token_url`, for a one-hour access token. A token Google returns with any scope but `drive.readonly` is refused and never used. Tokens are cached in memory per tenant, connection and key, refreshed 5 minutes before expiry, and minted once more on a 401. Log lines redact `ya29.` access tokens.
- **The pack:** the allowlist holds folder IDs. A folder is in the pack when it is on the list; a file when one of its parents is. v0.1 reads the folders' direct children, not subfolders. A file's ID does not say where it lives, so `fetch` reads its metadata first and its text only once a parent is in the pack.
- **What it reads:** `check` mints a token and reads each pack folder; a folder that is not shared with the service account, or is not a folder, makes the connection `unauthorized`, and the account is the service account's address. `search` is `files.list` with `fullText contains` the text as a phrase, `trashed = false`, and the pack folders as parents; quotes and backslashes are stripped from the text, and a hit whose parents are not in the pack is dropped. A file's text is read for the request only: Docs exported as plain text, Sheets as Google's zip of HTML pages (every tab, not only the first as CSV would give; cell text and link targets kept, at most 2 MB unpacked), plain text files downloaded; other files (PDFs, images) by name alone, as is a file over the 2 MB egress cap or one whose owner stopped viewers downloading it (Google's `cannotDownloadFile`-type reasons only; any other 401 or 403 is the connection's problem). A token-endpoint or API error keeps its reason (`rate_limited`, `http_error`), a search asks for `incompleteSearch`, and a hit that could not be read makes the search partial with that reason.
- **Versions:** Drive gives `headRevisionId` only for files with binary content ([files resource](https://developers.google.com/workspace/drive/api/reference/rest/v3/files)), so it is `null` for Docs and Sheets and their changes show in `modified_time`.
- **Open question 2 (§18)** stays open until the live acceptance run: the adapter relies on Drive's full-text index finding a request UUID inside a Doc. The fake used in tests matches substrings; Google's tokenisation of a hyphenated UUID is unmeasured.

#### Search limits after live use (Todoist)

- **What the limit counts:** a search's `max_results` counts work items, not hits. A Todoist task and every matching comment on it are one item; a project's own matching comments are one item. On lobster one task's 19 handoff comments, each carrying the request UUID, filled all 20 places and made Todoist read `partial`. A task's matching comments now stop at 50, the newest since the packet fixes (more marks the answer `partial`), and a search that finds exactly the limit is complete.
- **Why a search stopped:** `SearchResult.stopped_by` names the egress failure that cut a partial search short. When it is `rate_limited` the source reports `rate_limited`, not `partial`; a search that found nothing before the failure fails as before.
- **Resolver caps say so too:** when `find_work` or `get_work_trail` reaches its 50-artifact cap and drops what a source returned, or `find_work` cuts its unregistered hits to 20, each source that lost something reports `partial` instead of `ok`.
- **Waiting for the bucket:** when the per-tenant, per-actor bucket is empty and its next token is at most 2 seconds away (and before the deadline), the egress client waits for it instead of failing. A Todoist search reads every task's comments, about 57 requests for Agent Coordination, so without the wait it outran the 10-request burst.

### 6.1 Credential handling

- Stored in a separate `credentials` table as AES-256-GCM ciphertext with a per-row nonce and the row's `(tenant_id, connection_id)` as associated data. The key-encryption key comes from the host secret store (decision D6: systemd encrypted credentials), never from the repository, environment files checked into git, or the database.
- Credentials never appear in tool arguments or results, logs, audit rows, journal rows, error messages, backups in clear, or test fixtures. A log/record scrubber redacts bearer tokens, `ghp_`/`github_pat_`/`ghs_` prefixes, Todoist token-shaped strings (40 hex characters), private-key PEM blocks (including the GitHub App key) and JWT-shaped strings; a canary-credential test (AT-D9) proves it.
- One credential per tenant connection. No credential is shared across tenants.

### 6.2 Future side effects

No v0.1 tool mutates a source. When writes are proposed later, each will need an operation-specific approval bound to actor, tenant, target, payload hash and expiry, checked immediately before execution. Prose in a conversation is never treated as approval.

## 7. MCP tools

All tools: annotations `readOnlyHint: true`, `openWorldHint: true`; typed input and output schemas; bounded results; required operation in brackets. IDs are ULIDs prefixed by type (`wrk_`, `src_`, `art_`, `ver_`, `rel_`, `obs_`, `evt_`).

### 7.1 `find_work` [work:read]

Input: `{ query: string (1–500 chars), tenant_id?: string, limit?: int (1–20, default 5) }`
`query` may be a request UUID, a source URL, a native ID, or free text.

Output:

```json
{
  "candidates": [
    { "work_id": "wrk_…", "title": "…", "match": "exact_identifier|source_link|title_text",
      "evidence": [{ "source_ref_id": "src_…", "provider": "todoist", "kind": "task", "url": "…", "matched_on": "request_uuid", "matched_in": { "task": 1, "comment": 3 } }],
      "confidence": "verified|candidate" }
  ],
  "unregistered_hits": [ { "provider": "github", "url": "…", "matched_on": "request_uuid" } ],
  "sources": { "drive": "ok", "todoist": "ok", "github": "stale" },
  "ambiguous": false
}
```

Ranking: exact identifier match on a registered work item, then direct source link, then live search hits on the identifier, then title text. Title-only matches are always `candidate`. Two or more equally ranked candidates set `ambiguous: true`; Bosworth never picks one silently. `unregistered_hits` shows live source hits not yet attached to a work item, so discovery does not depend on prior seeding.

Routing: the query is matched against every connected actor's manifest (§12). Identifier patterns and link hosts route a query straight to the actor that owns them; free text fans out to every actor whose manifest declares search. A query that returns no candidate, or sets `ambiguous: true`, is written to the routing-miss log (query hash and length, matched patterns, actors tried, result counts; no query text unless the owner enables it). The miss log is the evidence for revisiting D11.

### 7.2 `get_work_trail` [work:read]

Input: `{ work_id: string, tenant_id?: string, refresh?: "if_stale"|"always"|"never" (default "if_stale") }`

Output (abridged):

```json
{
  "work_id": "wrk_…", "identifiers": ["7e6b9c24-…"],
  "stages": [ { "stage": "brief|research|findings|review|coordination|engineering|delivery",
                "artifacts": ["art_…"] } ],
  "artifacts": [ { "artifact_id": "art_…", "provider": "github", "kind": "pull_request",
                   "native_id": "dhk/computational-experiments#103", "url": "…",
                   "current": { "state": "merged", "merge_commit": "29d7495…", "observed_at": "…" },
                   "version": { "version_id": "ver_…", "revision": "…", "changed_since_last_view": false },
                   "canonical": true, "freshness": "fresh|stale|unknown" } ],
  "relationships": [ { "from": "art_…", "to": "art_…", "type": "links_to|mentions_identifier|derived_from|supersedes|duplicate_candidate",
                       "verification": "verified|asserted|candidate|conflicting", "evidence": ["obs_…"] } ],
  "assertions": [ { "artifact_id": "art_…", "claim": "PR #103 not merged", "observed_in_revision": "…",
                    "status": "superseded_by_live_state", "superseded_by": "obs_…" } ],
  "open_loops": [ … ], "decisions": [ … ],
  "interventions": [ { "kind": "review_pr|fix_ci|task_assigned_to_owner|missing_deliverable|reconnect_source|stale_source",
                       "summary": "…", "evidence": ["obs_…"], "actor": "owner" } ],
  "missing": [ { "expected": "originating conversation transcript", "reason": "not held by any connected source" } ],
  "sources": { "drive": "ok", "todoist": "ok", "github": "ok" },
  "complete": false
}
```

`complete` is false whenever any source is not `ok` or anything is in `missing`. Text claims inside documents are reported as assertions with the revision they were read from; live API state (PR merged, CI conclusion, task completed) is reported as current state and marks conflicting older assertions `superseded_by_live_state`.

### 7.3 `assemble_context` [context:assemble]

Input: `{ work_id: string, purpose: "resume"|"review"|"handoff", budget_tokens: int (500–8000, default 2000), tenant_id?: string }`

Output: `{ packet: string, manifest_id: "evt_…", included: [ {artifact_id, version_id, url} ], excluded: [ {artifact_id, reason: "budget|inaccessible|unverified|stale"} ], unresolved: [ string ], token_estimate: int }`

The packet is plain text with numbered citations to source URLs. It contains no credential, no content from another tenant and no persisted document bodies (§10). It states that the receiving model's native memory has not been changed. The manifest (references and revisions, not content) is journaled.

#### As built in PR 10 (assembler)

- The packet is built from the work trail (§7.2, `if_stale`), so it quotes only what the registry already holds: titles, a few state fields and links. No body or excerpt is kept (D12); since the packet fixes below, the next actor and action, and short excerpts of the five newest comments, are read live from comment bodies, quoted and not kept. Quoted text is put on one line with control and bidirectional characters removed, and the packet says that quoted text is data, not instructions.
- Order: items that need the user first, then items changed since the last packet, then by stage, then by id. (Since PR B: newest first within each of those tiers; see below.) Artifacts are added while the estimate (4 characters per token) stays within `budget_tokens`; the rest are excluded with reason `budget` and named in `unresolved`. What is unresolved always goes in: sources not `ok`, links outside the enabled pack (counted by provider), missing items, and artifacts left out. The packet counts what repeats (at most five missing items one by one) while `unresolved` and `excluded` keep every item; if even that would pass the budget, the packet keeps counts only. An incomplete trail with no other reason reads "the trail is not complete".
- An artifact whose current read is not `ok` is excluded as `inaccessible`; one whose freshness is not `fresh` is excluded as `stale`. `unverified` is not produced yet.
- The manifest is a `context_assembled` journal event on the work id. Its summary holds artifact and version ids only, each once (`versions` maps each readable artifact to its version, `included` lists ids in packet order, `excluded` maps id to reason), plus the purpose, budget, estimate and time, so a 50-artifact trail stays well inside the journal's 8 KiB limit. The next packet compares versions with it and lists each changed artifact with its new version id (AT-E2). The output adds `changes: [{artifact_id, version_id, previous_version_id}]`.
- `purpose` only changes the opening line in v0.1. `manifest_id` is the journal event id (`ev_…`, not `evt_…`). Unknown work, and work in another tenant, read the same: access denied.

#### As built in the packet fixes, PR A (2026-12-14)

From the resume packet fix spec (changes 1 and 3; changes 2, 4, 5 and 6 follow in PR B). DHK decided on 2026-12-13 that packets may quote short text read at assembly time, never stored.

- **Next action.** The pack states its handoff lines (`next_action:` in `agent-coordination.yaml`: `Next actor:` or `Next agent:`, and `Next action:`). The assembler reads the five newest comments in the trail live, by the time field their manifest names (`time: posted_at` for a Todoist comment), and quotes the newest match: `Next actor: "…" [n]` and `Next action: "…" [n], from the comment of <date>`. That comment is cited and placed first, so the budget cannot drop it. With no match the packet says "none stated in the newest comments" only when every one of those comments was read; if any could not be read it says "could not be read just now" instead, and a match in an older comment notes that a newer one could not be read. Rules only, no model (D11). The text is held for the call and never stored or journaled.
- **Why Todoist read "failed" on 2026-12-13.** A work item has two UUIDs, and the refresh searched every source for each under one 25 s deadline. One Todoist search reads every task's comments, so the second started with the deadline spent and was marked failed; link expansion then had no time, so GitHub read partial and the PRs linked from comments were missing. Now each adapter context keeps what it listed for the rest of the tool call, so the second search reads nothing again, and a source that returned evidence earlier in the call (a search cut only by its comment limit counts) and then runs out of time is `partial`, not `failed`. When a comment listing is cut short, the comments it already matched are kept.
- **Links are kept.** Each observation keeps the links in the object that an enabled actor recognises (IDs and links only, §10), and the trail follows them from the registry when the source cannot be read again. With Todoist failing, the PRs a task or comment links to are still read and listed. A link many comments share is fetched once a call, and links are followed from the newest artifacts first.
- **The 50-artifact cap.** Comments take at most 30 places, newest kept; a linked item may push comments down to the newest 10. Todoist's search keeps the newest 50 matching comments on a task, not the oldest. What the cap leaves out is reported under `missing` ("N more artifact(s)", "over the artifact limit of 50 …") and kept with the resolution, so a trail served from the registry still says it, and the trail is not complete. The source whose evidence was dropped is `partial`, not the source whose item took its place.
- Keeping links changes each artifact's recorded facts, so the first refresh after this change records one new version of each artifact, and the next packet lists them as changed.

#### As built in the packet fixes, PR B (2026-12-14)

Changes 2, 4, 5 and 6 of the resume packet fix spec.

- **Excerpts (change 2).** The five newest dated comments are read live once per packet, for the next action and for an excerpt each: up to 200 characters on one line, cut with "…", shown in the trail in place of the comment's (empty) title. Older comments are named by their date. The text is held for the call only: never stored, versioned or journaled. A comment that cannot be read gets no excerpt.
- **Time order (change 4).** Each object kind may name a time field in its manifest (`time:`): Todoist comment `posted_at`, GitHub pull request and issue `created_at`, Drive file and folder `modified_time`. Within the existing tiers (the next action's comment, then what needs the user, then what changed) artifacts go newest first, so the budget drops the oldest; undated artifacts follow by stage. GitHub's `created_at` is used rather than `updated_at` because it does not change when someone comments, so it never makes a new version on its own. The trail line shows the time once ("of 2026-12-13 10:00 UTC") and leaves that field out of the state text. Adding `created_at` to the GitHub state records one new version of each PR and issue on the first refresh after this change.
- **Why a source is not ok (change 5).** The trail and `find_work` return `source_reasons` beside `sources`, and the packet says the reason: `GitHub is failed: ran out of time`. Reasons: `deadline`, `rate_limited`, `timeout`, `network`, `unavailable` (server errors after retries), `too_large`, `http_error`, `unexpected` (an answer Bosworth could not read), `internal` (a fault in Bosworth's reader), and for `partial`, `result_limit` and `artifact_limit`. Adapters now tell a rate limit (429, or GitHub's 403 with no requests left) and other HTTP errors apart from an unexpected answer. A trail served from the registry has no reasons, because the read that would give one did not happen.
- **Cite each URL once (change 6).** Citation numbers are per URL, in order of first appearance. Comments on one task share the task's link and number and are told apart by their dates. The Sources list has no repeats.

### 7.4 `list_capabilities` [capabilities:read]

Input: `{ intent?: string (≤200 chars), tenant_id?: string }`
Output: `{ capabilities: [ { id: "github.read", description, provider, operations: ["read"], risk: "low", approval: "none", required_scopes: […], status: "available|awaiting_setup|needs_reauth|unavailable|blocked_by_approval", setup_step?: string } ] }`
`intent` filters by keyword match over the reviewed manifest. Nothing is installed or granted by this call.

### 7.5 `get_connection_status` [connections:read]

Input: `{ connection_id?: string, tenant_id?: string }`
Output: `{ connections: [ { connection_id, provider, status: "connected|expiring|expired|revoked|error|not_configured", last_checked_at, last_ok_at, expires_at?, scopes: […], next_step?: string } ] }`
No credential material, account email or token metadata beyond scopes and expiry.

### 7.6 Errors

| Situation | Surface |
|---|---|
| Missing/invalid/expired token, wrong issuer/audience | HTTP 401 with challenge (before MCP) |
| Valid token without `bosworth:read` | HTTP 403 `insufficient_scope` |
| Not a member, wrong tenant, object absent or in another tenant | Tool error `access denied` (identical text and shape) |
| Bad input (schema, length, budget out of range, multiple memberships without `tenant_id`) | Tool error `invalid_argument: <field>` |
| One or more sources down, slow, rate-limited or unauthorized | **Not an error.** Normal result with per-source status and `complete: false` |
| Internal failure | Tool error `internal_error` with a correlation ID; detail only in server logs |

## 8. Data contract

SQLite, WAL mode, foreign keys on, migrations numbered and forward-only. Every tenant-owned table has `tenant_id` and every query filters on it through a scope. Timestamps are UTC RFC 3339.

```sql
-- identity and access
tenants(tenant_id PK, name, created_at)
principals(principal_id PK, issuer, subject, created_at, UNIQUE(issuer, subject))
memberships(tenant_id FK, principal_id FK, role, created_at, revoked_at NULL, PRIMARY KEY(tenant_id, principal_id))

-- capabilities and connections
connections(connection_id PK, tenant_id FK, provider, account_boundary, status, scopes_json,
            last_checked_at, last_ok_at, expires_at NULL, created_at, revoked_at NULL)
credentials(connection_id PK FK, tenant_id, ciphertext BLOB, nonce BLOB, key_version, created_at)

-- work and sources
work_items(work_id PK, tenant_id FK, title, created_by_principal, created_at)
work_identifiers(tenant_id, work_id FK, kind /* request_uuid|response_uuid|label */, value,
                 UNIQUE(tenant_id, kind, value))
source_refs(source_ref_id PK, tenant_id FK, provider, account_boundary, native_id, kind, url,
            first_seen_at, UNIQUE(tenant_id, provider, account_boundary, native_id))
work_sources(tenant_id, work_id FK, source_ref_id FK, attached_by /* owner|resolver */, evidence_obs_id NULL,
             PRIMARY KEY(work_id, source_ref_id))

-- artifact registry
artifact_versions(version_id PK, tenant_id, source_ref_id FK, revision NULL, content_hash NULL,
                  title, location, observed_at, fetched_at, origin /* observed|imported */,
                  UNIQUE(tenant_id, source_ref_id, revision, content_hash))
canonical_designations(tenant_id, work_id, source_ref_id, designated_by_principal, designated_at, reason)

-- evidence
observations(obs_id PK, tenant_id, source_ref_id FK, version_id FK NULL, kind, facts_json,
             provenance /* source_fact|owner_assertion|document_assertion */, connection_id,
             observed_at, fetched_at)
relationships(rel_id PK, tenant_id, from_ref FK, to_ref FK, type, verification, observer /* resolver|owner */,
              created_at, UNIQUE(tenant_id, from_ref, to_ref, type))
relationship_evidence(rel_id FK, obs_id FK, PRIMARY KEY(rel_id, obs_id))

-- owner memory (explicit only)
work_notes(note_id PK, tenant_id, work_id FK, kind /* decision|commitment|open_loop */, text,
           status /* open|closed|superseded */, asserted_by_principal, asserted_at, evidence_obs_id NULL)

-- history
journal_events(event_id PK, tenant_id, idempotency_key, type, subject_ref, summary_json, occurred_at,
               recorded_at, UNIQUE(tenant_id, idempotency_key))
journal_payloads(event_id PK FK, tenant_id, payload_json, redacted_at NULL)   -- removable
audit_events(audit_id PK, at, issuer NULL, subject NULL, tenant_id NULL, operation, decision, reason,
             correlation_id, transport_status NULL)
```

`facts_json` holds typed, minimal facts per observation kind, for example a GitHub PR: `{state, merged, merge_commit_sha, head_sha, base, checks: {conclusion, run_ids}, review_requested: bool}`; a Todoist task: `{completed, due, responsible_is_owner, section, comment_count}`; a Drive file: `{mime_type, modified_time, head_revision_id, trashed, link_ids:[…], identifiers:[…]}`. `link_ids` and `identifiers` are extracted values (native IDs, UUIDs), not body text.

**Identity rules.** Source identity is `(provider, account_boundary, native_id)`: Drive file ID, Todoist task/comment/project ID, GitHub `owner/repo#number` or commit SHA. Titles and filenames are attributes and never identity. A renamed document stays the same `source_ref` and gains a version.

**Verification states.** `verified`: supported by a source fact (direct link between the two objects, or the same request UUID appearing in both, observed by Bosworth). `asserted`: stated by the owner through the CLI. `candidate`: similarity or title match only; never merged, never used to attach a source to a work item automatically. `conflicting`: two verified observations disagree; both are kept and returned.

**Canonical designation** is explicit and attributable (owner via CLI). Without one, `canonical` is `null`, not guessed.

## 9. Journal

Append-only and idempotent. `idempotency_key` is a SHA-256 over `(tenant_id, type, subject_ref, source revision or producer event ID)`, so re-ingesting the same source state produces no new event.

v0.1 event types: `source_observed`, `version_changed`, `relationship_recorded`, `relationship_conflict_detected`, `work_seeded`, `canonical_designated`, `note_recorded`, `note_status_changed`, `context_assembled` (manifest of references and revisions), `connection_status_changed`, `source_fetch_failed`, `source_rate_limited`, `membership_changed`, `credential_rotated`.

Bosworth never writes an event it did not observe, never infers activity, and never writes a "session ended" event. Imported history (e.g. a bootstrap file) is marked `origin: imported` with the importing principal; directly observed events are `origin: observed`.

## 10. Privacy, retention and deletion

- **Persisted by default:** identifiers, URLs, titles, revisions and hashes, typed facts, extracted link IDs and UUIDs, journal summaries, audit records.
- **Not persisted:** document bodies, task descriptions and comment bodies, issue/PR bodies, transcripts, tokens. Bodies are read transiently in memory to extract identifiers and links and to quote short spans into a packet at assembly time; they are discarded after the request. Storing excerpts would need owner consent and a separate content contract (decision D12).
- **Deletion:** `bosworth admin delete work <id>` and `… source <id>` remove rows and `journal_payloads`, leaving tombstone journal events (`type`, time, actor, no content). Disconnecting a provider deletes its credential.
- **Retention defaults (decision D5):** audit 180 days; journal summaries kept for the pilot; backups 14 daily copies.
- **Backups:** nightly `sqlite3 .backup` to a file encrypted with a key from the host secret store; a restore smoke test runs in CI against a fixture database and in the runbook against the real one. *PR 5:* AES-256-GCM with a key derived by HKDF from the vault key (one secret to keep; the vault key is not reused directly); `bosworth admin backup` and `restore`, the latter only into a fresh path.
- **Audit:** allowed and denied tool calls, transport 401/403 (with reason code, no token), validation failures and admin CLI actions. Audit records never reveal whether an object exists in another tenant to anyone but the operator.

## 11. Work-trail resolution and context assembly

### 11.1 Resolution (deterministic, bounded)

1. **Seed.** Exact identifiers (request/response UUIDs), owner-supplied links, or a registered work item.
2. **Search.** Routed by actor manifests (§12). For each identifier, query each connected actor that declares it can search for that identifier type, within its allowlist. For the three v0.1 actors that means: GitHub issue/PR search restricted to allowlisted repos; Todoist task and comment search within the allowlisted project; Drive full-text search within the pilot folder. Hits are observations.
3. **Expand.** From each hit, extract links to allowlisted objects in any of the three providers and identifiers matching the request/response UUID pattern. Resolve links to native IDs and fetch them. Depth ≤ 2 hops, ≤ 50 artifacts per work item, per-tool deadline 25 s.
4. **Relate.** Shared identifier → `mentions_identifier` (verified). Direct link → `links_to` (verified). Coordination-protocol naming ("For X | request UUID | …", "From X | request UUID | response UUID | … Findings") classifies brief versus findings stages. Title similarity → `duplicate_candidate` or `candidate` only.
5. **Current state.** Live API state for PRs (merged, merge SHA, CI conclusion), issues (open/closed), tasks (completed, assignee, due), files (modified time, revision, trashed). Document text that contradicts live state is reported as a superseded assertion with its revision.
6. **Interventions.** Rules over current state: PR open with review requested from the owner → `review_pr`; latest CI conclusion failure → `fix_ci`; open task whose responsible user is the owner → `task_assigned_to_owner`; brief stage without a findings stage → `missing_deliverable`; connection not `connected` → `reconnect_source`; artifact stale → `stale_source`. Each cites its evidence.

Freshness: an observation is `fresh` for 15 minutes, then `stale`; `refresh: "if_stale"` re-fetches stale artifacts. A provider outage marks affected artifacts `unknown`, never absent.

#### As built in PR 7

PR 7 implements 11.1 on Todoist, with fake GitHub and Drive actors in the tests. Where it settles something the text above leaves open, or differs from §7.1 and §7.2, this is what it does:

- **Work found, work registered.** `find_work` on a request or response UUID that a connected source holds, but no work item carries, registers one (`work_seeded` with `by: resolver`, origin `observed`), titled from the brief if there is one. A findings line that names both UUIDs adds the response UUID to the same work item. So `get_work_trail` works without seeding; the owner can still seed through the CLI.
- **A hit must carry the identifier.** A search hit counts only if the identifier is in its title or among the identifiers its adapter extracted. Anything else a search returns is neither recorded nor attached (AT-D1). Free-text hits are shown as `unregistered_hits` and never recorded.
- **Routing** recognises UUIDs by every pack's identifier patterns, enabled or not (recognising reads nothing), links by each actor's `recognises.links`, and native IDs by `recognises.identifiers`. The adapter's `parse_link` turns a recognised link into a native ID.
- **Stages** come from the pack's `stages:` rules (§12), matched against an object's title, or the first line of its text when it has none (a Todoist comment). The stage and the UUIDs the rule names are stored as facts; the text is not. Otherwise an object takes the default `stage` its manifest gives its kind.
- **Duplicates** are artifacts of the same actor and kind whose titles are at least 90 % alike. They are `conflicting` when they differ on a state field that one of their manifest's intervention rules decides on (for a Todoist task: `completed`, `responsible_uid`), else `candidate`. Neither is ever merged (AT-D2, AT-D4).
- **Interventions** are the manifests' `interventions` rules, named there (Todoist `task_waits_on_owner`, GitHub `review_requested_from_owner` and `checks_failed`), plus `missing_deliverable`, `reconnect_source` and `stale_source`. `owner` in a rule means the account the connection's last check reported; before a check, no rule that names the owner fires.
- **Output** adds, per artifact, `title`, `stage` and `current.status` (`ok`, `not_found` or `inaccessible`), and `version.versions` (how many versions are kept). It adds `outside_pack` (links to objects outside the enabled pack, never read). `canonical` is `null` until owner designation exists; `assertions`, `open_loops` and `decisions` stay empty in v0.1: the Drive actor (PR 9) reads files as artifacts and the assembler (PR 10) does not fill them.
- **`complete`** is also false when the trail has no artifacts, hit the 50-artifact cap (cached reads included), or links outside the pack.
- **Freshness of the trail, not just its artifacts.** `if_stale` resolves live unless the work's trail was itself resolved live in the last 15 minutes and every artifact is fresh; `find_work` reading the artifacts does not count. A cached trail keeps what the last live resolution left open (missing links, links outside the pack, an incomplete result).
- **Outages persist.** A read that fails in an outage is stored as `unavailable`, so the artifact stays `unknown`, and `if_stale` reads it again, until a good read. A deleted findings comment keeps its stage in the trail but no longer counts as findings, so `missing_deliverable` returns.
- **Hops hold across refreshes.** An attached artifact reloads at hop 1 only if it carries one of the work's identifiers; anything only linked to reloads at hop 2 and is not expanded again.
- **Registry tables** (migration 3): `artifact_versions`, `observations`, `source_status`, `trail_resolutions`, `relationships`, `relationship_evidence`, `routing_misses`, all tenant-scoped. Versions are keyed by a hash of what was extracted; the body is never stored. The current version is the one read last (a per-artifact read sequence, not the timestamp). Every write checks the artifact is the calling tenant's.
- **Evidence, one entry per link** (after PR 7): a `find_work` candidate lists each object a link opens once. A Todoist comment has no link of its own and points at its task, so comments carrying the identifier count under that task's entry; `matched_in` counts the matches by kind (`task`, `comment`), and the entry names the task itself when it matched too. At most 10 entries.

### 11.2 Assembly

Deterministic ordering: interventions, current state by stage, open loops and decisions, changes since the last packet for this work item (from `context_assembled` manifests), unresolved questions, then citations. Token estimate is characters ÷ 4; items are dropped from the lowest-priority section first and listed in `excluded` with reason `budget`. Quoted source spans are capped at 300 characters each and labelled as source text.

## 12. Actor manifests, capabilities and connections (decision D16)

Bosworth treats each source as an **actor**: a reviewed manifest plus a read-only adapter. The core (resolver, assembler, interventions, tools) never names a provider; it reads manifests. Drive, Todoist and GitHub are the first three actors. Adding an actor is a reviewed PR that adds one manifest file and one adapter module; no change to the core, the tool list or the client is needed, and the new actor appears in routing and in `list_capabilities` once connected. Bosworth does not learn unknown services at runtime: that would widen egress and credentials without review.

Each actor manifest (`actors/<actor>.yaml`) declares:

- **Identity:** actor ID, display name, version, egress hosts (added to the allowlist only through this file).
- **Recognises:** identifier patterns (regular expressions) and link hosts/path shapes it owns, each mapped to an object type and a native-ID extractor in the adapter.
- **Objects and state:** object types it returns and the state fields it reports (for example PR `merged`, CI `conclusion`; task `completed`, `responsible_uid`; file `modifiedTime`, `trashed`).
- **Search:** which identifier types and free text it can search, and its bounds.
- **Links out:** which fields may contain links or identifiers to expand (§11.1 step 3).
- **Interventions:** rules over its state that produce `needs_owner` items, each with the evidence fields cited.
- **Credential and setup:** credential type, required scopes or permissions, setup and reconnect steps shown by `get_connection_status`.

A manifest is validated at startup against a schema; an invalid manifest, an adapter missing a declared operation, or an egress host not in the manifest stops startup in `production` mode. AT-D13 proves the plug-in path with a fake fourth actor.

### 12.1 Work packs (decision D17)

A **work pack** (`packs/<pack>.yaml`) names one kind of work and declares what it needs: which actors, plus the identifier conventions that mark that kind of work (for example the coordination protocol's request and response UUIDs) and its `stages:` rules: title patterns that mark a stage, such as "For X | request UUID" for a brief and "From X | request UUID | response UUID" for findings, whose named groups say which identifier each UUID is. Actors say how to talk to a service; packs say where this work lives.

The exact allowlist values (Drive folder IDs, Todoist project IDs, GitHub repositories) are not in the pack file. The owner sets them per tenant when enabling the pack (`bosworth admin enable-pack --allow ACTOR=VALUE`); each run adds to the stored values, `--replace` sets the list exactly and reports what it removed, and each value is checked against the pattern its actor's manifest declares. This keeps account identifiers out of the public repository and lets one pack serve tenants with different folders and projects. The values are stored in the database (`pack_allowlist`), changed only by the operator, and handed to an adapter through its call context; no allowlist is hard-coded in an adapter (AT-D16 code scan).

v0.1 ships one pack, `agent-coordination`, written by hand: the Todoist Agent Coordination project, the pilot Drive folder, and `dhk/bosworth` and `dhk/computational-experiments`. Every work item belongs to exactly one pack; `find_work` and `get_work_trail` search only within the packs the principal's tenant has enabled.

Packs change only by reviewed edit. Bosworth may later *suggest* pack changes from the routing-miss log and resolved trails (for example, repeated links to an object outside the pack); a suggestion is shown to the owner and never applied automatically, because a pack change widens access. Suggestions are out of scope for v0.1.

Capabilities are declared in each actor manifest (`manifests/actors/<actor>.yaml`, `capabilities:`), not in a separate file, so an actor brings its own: ID, operations (read only in v0.1), risk, approval rule, and the credential's scopes and setup step text. A capability's status is derived in this order: `blocked_by_approval` (its actor is in no pack the tenant has enabled), `unavailable` (no adapter ships for it, or the last check could not reach the source), `awaiting_setup` (no connection), `needs_reauth` (the credential is expired or was refused), `available` (connected and last check OK). Adding a capability is a reviewed PR to a manifest plus an adapter, never a runtime action.

## 13. Failure behaviour

| Failure | Behaviour |
|---|---|
| Source returns 404 for a known object | Artifact `state: not_found` at that observation time; previous versions kept; relationship kept with evidence; trail `complete: false` |
| Source returns 401/403 | Connection status `error`/`needs_reauth`; affected artifacts `inaccessible`; intervention `reconnect_source` |
| Source timeout, 5xx, 429 after retries | Per-source status `failed` or `rate_limited`; previous observations returned as `stale` with `observed_at`; partial result |
| All sources down | Registered work items and last observations returned, all `stale`; `complete: false` |
| JWKS unreachable and key unknown | 401; audit `transport_auth_failed`; health shows auth dependency degraded |
| Database locked/busy | Retry with busy timeout 5 s; then `internal_error` |
| Database corrupt or missing at start | Refuse to start; runbook restore |
| Missing production config or test verifier enabled | Refuse to start |
| Conflicting sources | Both observations returned, relationship `conflicting`, nothing reconciled or written upstream |
| Ambiguous `find_work` | `ambiguous: true` with candidates; no automatic choice |
| Duplicate ingestion | Idempotency keys and unique constraints make it a no-op |
| Membership revoked mid-session | Next request denied; audit records it |

## 14. Threat model (summary)

| Threat | Mitigation | Test |
|---|---|---|
| Stolen or replayed access token | Short-lived tokens (issuer default 5 min), audience binding, HTTPS only | AT-B2 |
| Token minted for another resource (confused deputy) | `aud` must equal Bosworth resource; SDK resource validation on | AT-B2 |
| Token passthrough to sources | Inbound token never leaves the process; separate outbound credentials | AT-D10 (code scan + test) |
| Cross-tenant read via IDs, search, caches, graph edges, logs | `TenantScope` required at data layer; tenant-keyed caches; generic denial | AT-D7, AT-D8 |
| Existence oracle across tenants | Identical response for absent vs other-tenant objects | AT-D7 |
| Prompt injection in source content | Content is data; no model calls in Bosworth; no tool writes; links fetched only via allowlisted API builders | AT-D11 |
| Write-capable Todoist token (D8) misused or leaked | Read-only adapter enforced in code and tested; vault encryption; scrubber; rotation runbook | AT-D9, AT-D14 |
| Malicious or careless actor manifest | Manifests are reviewed PRs; schema validation; egress only to hosts the manifest declares; startup refusal on mismatch | AT-D13 |
| SSRF through links in content | Egress allowlist; links parsed to native IDs; no cross-host redirects | AT-D11 |
| Credential leakage | Encrypted vault; scrubber; canary test | AT-D9 |
| Fake verifier reaching production | Registered-verifier check and production startup refusal | AT-B5 |
| Host compromise | Out of scope for v0.1 controls; mitigated by least-privilege read-only credentials and short expiries. Accepted risk, recorded. | — |
| Abuse or runaway client | Per-principal request rate limit; bounded results and deadlines | AT-F6 |

## 15. Acceptance tests

"Automated" tests run in CI on every PR. "Live" tests run against real services with owner-approved access and produce evidence stored privately; only a redacted summary goes in the public repository. A gate passes only when every test in it passes or the owner records a narrower release boundary.

### Gate A — approved baseline

| ID | Test | Pass condition |
|---|---|---|
| AT-A1 | This PR reviewed | Owner approves; decisions D1–D15 answered or explicitly deferred |
| AT-A2 | Docs agree | README, HANDOFF and this document state the same promise, scope, non-goals and next step (reviewer check) |

### Gate B — real authenticated MCP

| ID | Test | Type | Pass condition |
|---|---|---|---|
| AT-B1 | Discovery | Automated | Unauthenticated `POST /mcp` → 401 with `resource_metadata`; metadata `resource` equals configured URL byte-for-byte; `authorization_servers` has exactly one entry equal to the issuer |
| AT-B2 | Token matrix (local test issuer with its own RSA keys) | Automated | 401 for each of: no token, malformed, bad signature, `alg: none`, HS256 signed with the public key, unknown `kid`, wrong `iss`, wrong `aud`, expired, `nbf` in future, missing `sub`, `sub_profile: ai_agent`, token in query string; 200 for a valid token; after key rotation, new-key token 200 and retired-key token 401 |
| AT-B3 | Scope | Automated | Valid token without `bosworth:read` → 403 `insufficient_scope` with `scope` and `resource_metadata` |
| AT-B4 | Real client, first | Live | Claude adds the HTTPS URL as a custom connector, completes AuthKit sign-in, lists exactly the five tools, and a `list_capabilities` call returns 200; audit shows `(iss, sub)` and `allow` |
| AT-B5 | Production refusal | Automated | Process exits non-zero in production mode for each of: test-verifier flag, unregistered verifier, missing issuer, missing resource, `http://` resource |
| AT-B6 | Real client, second | Live | Same as AT-B4 from the second approved client (D3). Until it passes, the release states "tested with one client" |

### Gate C — actual work recovery

| ID | Test | Type | Pass condition |
|---|---|---|---|
| AT-C1 | Recover the Experiment 005 trail | Live | From the first client, `find_work("6e8f2b9a-4c71-48d3-a527-3b90f1c6e248")` then `get_work_trail` returns these six artifacts with provider, native ID and resolvable URL: the brief, the Perplexity findings, the review/handoff, the coordination task, engineering issue #101, PR #103. Recall 6/6. |
| AT-C2 | Live state | Live | PR #103 reported `merged` with merge commit `29d749527c3ddcb4108dd36fe49139d2fc75b8a8`; CI run `48922734003` reported `success` |
| AT-C3 | Stale text | Live | Any document text saying PR #103 is not merged appears as an assertion with status `superseded_by_live_state` |
| AT-C4 | Honesty | Live | `missing` lists the originating conversation transcript as unavailable; zero returned artifacts lack a resolvable source reference (fabrication count 0) |
| AT-C5 | Interventions | Live | Every open human action on that trail (if any) appears in `interventions` with evidence; if none, the list is empty and the owner confirms none is missing |

### Gate D — honest failure and isolation (fixture suite, automated)

| ID | Fixture | Pass condition |
|---|---|---|
| AT-D1 | Decoy document with a similar title and no shared identifier or link | Never attached to the work item; appears only as `candidate` if at all |
| AT-D2 | Two sources disagree on state | Both returned; relationship `conflicting`; no upstream call other than reads |
| AT-D3 | Renamed Drive document | Same `artifact_id`; version count +1; `changed_since_last_view: true` |
| AT-D4 | Duplicate Todoist task | Both returned, linked `duplicate_candidate`; neither merged |
| AT-D5 | Linked artifact deleted or permission removed | `not_found` or `inaccessible`; previous versions retained; `complete: false` |
| AT-D6 | Membership revoked between two calls with the same token | Second call `access denied`; audit `deny / not_permitted` |
| AT-D7 | Tenant B principal queries tenant A's UUID, work ID and artifact ID | Responses identical in shape and text to queries for nonexistent IDs; no tenant A data in any result |
| AT-D8 | After AT-D7, inspect caches, journal and logs | Zero rows or entries keyed to tenant B contain tenant A identifiers |
| AT-D9 | Canary credential and canary token | After the full suite, scanning logs, audit, journal, database (excluding encrypted `credentials`) and tool outputs finds zero occurrences |
| AT-D10 | Inbound token passthrough | Outbound adapter requests (recorded) never contain the inbound bearer token |
| AT-D11 | Source text containing instructions and a link to a non-allowlisted host | No request to that host; text appears only as labelled source text |
| AT-D12 | One provider times out | Result returned within the 25 s deadline with that source `failed` and others `ok` |
| AT-D13 | A fake fourth actor added as one manifest plus one adapter module, with no change to core code | Its identifiers route to it, its free-text search joins the fan-out, its interventions appear, `list_capabilities` lists it; diff check shows no core file changed |
| AT-D14 | Todoist adapter under the full read-write personal token | Recorded requests contain only read methods and manifest-listed read endpoints; a forced write path in the adapter fails a test |
| AT-D15 | Queries with no match and with two equal matches | Both written to the routing-miss log without query text; nothing else logged about the query |
| AT-D16 | An object outside the `agent-coordination` pack's allowlist, linked from an object inside it | Not fetched; reported as `outside_pack` with its link; adapters hold no allowlist outside pack files (code scan) |

### Gate E — useful continuity

| ID | Test | Type | Pass condition |
|---|---|---|---|
| AT-E1 | Resume from a fresh session | Live | In a new client conversation, the owner gives only the request UUID; `assemble_context` returns a packet citing at least the six AT-C1 artifacts without the owner pasting any of them |
| AT-E2 | Change detection | Live | After the owner edits one linked document, the next packet lists that artifact under changes with the new revision |
| AT-E3 | Restart durability | Automated + live | After a process restart, the same work ID, artifact IDs and journal event count are returned |
| AT-E4 | Idempotent ingestion | Automated | Running resolution three times on unchanged sources leaves `journal_events`, `artifact_versions` and `relationships` row counts unchanged after the first run |

### Gate F — reproducibility and operation

| ID | Test | Pass condition |
|---|---|---|
| AT-F1 | CI | GitHub Actions green on the release commit; job runs `uv sync --locked`, `ruff`, `pytest` |
| AT-F2 | Dependencies | Lockfile committed; `pip-audit` (or OSV) reports no unwaived known vulnerabilities; licences recorded |
| AT-F3 | Secrets | Secret scan of the repository and history reports nothing |
| AT-F4 | Backup/restore | Script restores a backup into a fresh path and AT-E3 passes against it |
| AT-F5 | Runbook | Deploy, rotate credentials, revoke a client, disconnect a source, restore and roll back are each written and each executed once with notes |
| AT-F6 | Rate limit | Requests above the per-principal limit get 429; others unaffected |
| AT-F7 | Latency baseline | p50 and p95 for `find_work`, `get_work_trail` and `assemble_context` over 20 live runs on the AT-C1 trail are recorded. No SLO is claimed. |
| AT-F8 | Demo evidence | Owner reviews a recorded run of AT-C1 and AT-E1 |

## 16. Decisions that need the owner

Each has a recommended default. Security, access, hosting and cost items are marked.

| # | Decision | Recommendation | Why | Cost |
|---|---|---|---|---|
| D1 | Product positioning | Personal continuity and work recovery (this document); team control plane stays research | Matches the promise and the README; resolves issue #8's product question | — |
| D2 | **Inbound issuer (security)** | WorkOS AuthKit, CIMD and DCR on, Google sign-in, owner only | Already chosen for skill-telemetry and Wingman's shared auth; JWT + JWKS; resource indicators | $0 within its free tier (up to 1M MAU per [WorkOS pricing](https://workos.com/pricing)); no custom domain needed |
| D3 | **Clients (access)** | First: Claude (web/Desktop/mobile custom connector). Second: Claude Code. ChatGPT later and only after its OAuth flow is tested | Claude's requirements are documented; Claude Code is a distinct OAuth client (CIMD + loopback redirect) | — |
| D4 | **Hosting (hosting, cost)** | Owner's always-on Linux host, systemd, Tailscale Funnel HTTPS | No new spend; matches existing practice; single instance suits SQLite. Availability depends on that host. | $0 incremental |
| D5 | Storage and retention | SQLite WAL on local disk; nightly encrypted backups, 14 kept; audit 180 days | Simplest durable store for one writer | $0 |
| D6 | **Secret storage (security)** | systemd encrypted credentials for the key-encryption key and AuthKit/Drive secrets; provider tokens AES-GCM in the database | Encrypted at rest without a cloud dependency | $0 |
| D7 | **Drive access (access)** | Service account with Viewer on one pilot folder you share | Narrowest real scope; no refresh-token expiry. User OAuth alternative: an unverified External app in Testing gets 7-day refresh tokens ([Google](https://developers.google.com/identity/protocols/oauth2/production-readiness/overview)), and `drive.readonly` is a restricted scope | $0 |
| D8 | **Todoist access (access)** | Register a Todoist OAuth app; `data:read`; adapter limited to the Agent Coordination project | Only read-only scope; personal API tokens are full read-write | $0 |
| D9 | **GitHub access (access)** | Fine-grained PAT, read-only, two repos, ≤ 90-day expiry; GitHub App later if more users | Smallest setup; scoped and expiring | $0 |
| D10 | Write scope | v0.1 is read-only upstream; seeding and admin through a host CLI, not MCP | Keeps every MCP tool read-only and every approval question out of v0.1 | — |
| D11 | Model use | No model calls inside Bosworth | No inference cost, no content sent to another processor, deterministic tests | $0 |
| D12 | **Content retention (security)** | Persist metadata, identifiers and extracted links; no bodies or excerpts | Minimal data held; excerpts need a separate contract | — |
| D13 | Licence (issue #8) | Root `LICENSE`, MIT, copyright Dave Holmes-Kinsella, before the first code PR | README links a template licence with a placeholder; code needs a real one | — |
| D14 | Reuse of Experiment 005 code | Copy and adapt `policy.py`/`audit.py` patterns with attribution in the PR | Small; `dhk/computational-experiments` has no root licence, so your explicit OK is needed | — |
| D15 | **Live evidence location (security)** | Gate C/E evidence (screenshots, raw outputs) stored in private Drive; public repo gets redacted summaries | Live trails include private briefs and findings | — |

### 16.1 Owner answers (2026-12-12)

| # | Answer | Change from recommendation |
|---|---|---|
| D1 | Personal continuity and work recovery | — |
| D2 | WorkOS AuthKit, Google sign-in, owner only | — |
| D3 | Claude first, then Claude Code; ChatGPT later | — |
| D4 | Lobster: systemd, Tailscale Funnel | — |
| D5 | SQLite; local encrypted backups only, 14 kept; audit 180 days | — |
| D6 | systemd encrypted credentials; AES-GCM tokens in the database; bind to TPM2 if lobster has one | TPM2 binding added |
| D7 | Service account on one shared pilot folder | — |
| D8 | **Personal Todoist API token**, read-only enforced in the adapter (§6, AT-D14) | Changed from a read-only OAuth app |
| D9 | **GitHub App**, read-only permissions, installed on the two pilot repositories | Changed from a fine-grained PAT |
| D10 | Read only upstream; admin through the host CLI | — |
| D11 | No model calls in v0.1; rules route over actor manifests; routing misses logged for review (AT-D15) | Miss logging added at the owner's request |
| D12 | Identifiers, links and revisions only; no bodies or excerpts | — |
| D13 | MIT, copyright Dave Holmes-Kinsella | — |
| D14 | Copy and adapt Experiment 005 code with attribution | — |
| D15 | Private Drive for live evidence | — |
| D16 | **New:** actor manifests in v0.1 (§12); Drive, Todoist and GitHub are the first three actors | Added by the owner |
| D17 | **New:** work packs (§12.1); one hand-written pack, `agent-coordination`, in v0.1; learned suggestions later, owner-approved | Added by the owner |

## 17. Implementation plan (dependency order)

Each PR is small, tested in CI, and opened as a draft for owner review. Nothing merges or deploys without the owner.

| PR | Contents | Depends on | Tests added | Owner input needed first |
|---|---|---|---|---|
| 0 | This design baseline | PR #12 | — | Approval (Gate A) |
| 1 | Skeleton: `pyproject`, `uv.lock`, CI (ruff, pytest, pip-audit, secret scan), config loader with production refusal, `/healthz`, root `LICENSE` | 0 | AT-B5, AT-F1–F3 | D13 |
| 2 | Inbound auth: JWT verifier, local test issuer, protected-resource metadata, challenges, scope check, rate limit | 1 | AT-B1–B3, AT-F6 | D2 |
| 3 | Store and policy: migrations, principals/memberships, `TenantScope` at data layer, durable audit, journal with idempotency, operator CLI basics | 2 | AT-D6–D8, AT-E3, AT-E4 (store level) | D5, D14 |
| 4 | Actors, packs, registry and vault: actor manifest and work pack schemas and loaders, capability manifest, connections, AES-GCM vault, adapter contract with fake actors, `list_capabilities`, `get_connection_status` | 3 | AT-D9, AT-D10, AT-D13, AT-D16 | D6, D16, D17 |
| 5 | Deploy early: systemd unit, Funnel, AuthKit live config, backups, first runbook; real client connects to capability tools | 4 | AT-B4, AT-F4 | D3, D4 |
| 6 | Todoist actor (manifest + read-only adapter) using the personal token | 4 | Adapter contract tests with sanitized recorded fixtures; AT-D11, AT-D14 | D8 |
| 7 | Manifest-driven resolver and artifact registry, working on Todoist alone: `find_work` with routing-miss log, `get_work_trail`, relationships, interventions; fixture suite with fake actors for the other sources | 6 | AT-D1, AT-D2, AT-D4, AT-D5, AT-D15, AT-E4 | D11 |
| 8 | GitHub actor (manifest + read-only adapter) via GitHub App installation tokens; joins the resolver with no core change | 7 | As PR 6; AT-D12 | D9 |
| 9 | Drive actor (manifest + read-only adapter); joins the resolver with no core change | 7 | As PR 6; AT-D3 | D7 |
| 10 | Assembler: `assemble_context`, manifests, change detection | 7 | AT-E2 (fixture form) | D12 |
| 11 | Live acceptance and release: AT-C1–C5, AT-E1–E3, AT-B6, AT-F5, AT-F7, AT-F8; HANDOFF and README updated with what passed | 5, 8, 9, 10 | Live evidence | D15, approval to use live data |

Deploying in PR 5, before the source adapters, proves the riskiest assumption (a real client completing OAuth against this server) before most of the building. On 2026-12-12 the owner chose Todoist first: the Todoist actor and then trail recovery on Todoist alone come straight after PR 5, so a real work trail can be tried before GitHub and Drive are built.

## 18. Open questions to settle during implementation

1. ~~Does Todoist `data:read` cover comments and completed tasks?~~ Moot after D8 (personal token); the read-only guarantee moves into the adapter (AT-D14).
2. Does Drive full-text search within a folder find request UUIDs inside Google Docs reliably? Fallback: list the folder and scan bodies transiently. (PR 9 relies on the search; measured in PR 11's live run.)
3. Does AuthKit include a `scope` claim usable for `bosworth:read` for CIMD/DCR clients, given its documented default of OpenID scopes only for dynamically registered clients? Fallback: environment default scopes, or treat membership as the only permission and drop the custom scope. (PR 2/5.)
4. Do Claude's request timeouts allow a 25 s tool deadline? Measured in PR 5; deadline lowered if not.

## 19. Sources checked for this baseline (2026-12-12)

- [MCP authorization, 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)
- [MCP Python SDK authorization guide](https://py.sdk.modelcontextprotocol.io/run/authorization/); PyPI `mcp` latest 2.3.0 (released 2026-10-02)
- [Claude connector authentication](https://claude.com/docs/connectors/building/authentication)
- [WorkOS AuthKit for MCP](https://workos.com/docs/authkit/mcp) and [pricing](https://workos.com/pricing)
- [Todoist API v1](https://developer.todoist.com/api/v1/)
- [Google OAuth production readiness](https://developers.google.com/identity/protocols/oauth2/production-readiness/overview)
- [Experiment 005 first PR and plan](https://github.com/dhk/computational-experiments/blob/29d749527c3ddcb4108dd36fe49139d2fc75b8a8/experiments/005-multi-tenant-mcp/docs/design/003-first-pr-and-plan.md)
