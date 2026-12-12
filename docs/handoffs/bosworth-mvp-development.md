# Bosworth MVP — development handover

For Claude Duet • Prepared by ChatGPT/Codex • December 11, 2026

**Request UUID:** `7e6b9c24-31d8-4a5f-9e72-b8c4d0f136a9`

**Status:** proposed development handover; published for owner review, not dispatched to a development agent. This is not evidence of implementation or authorization to deploy.

Public engineering copy of the handover prepared December 11, 2026. Private knowledge and coordination links are deliberately omitted. The accepted repository design baseline must be established through the design PR described below.

Claude Duet manages the plan, engineering handoffs, review and evidence. Dave retains scope, merge, credentials, live-data consent and deployment approvals. The private coordination record remains outside this public repository.

## 1. Product promise and proof boundary

Bosworth lets me start in an existing AI client, describe the work, and recover what happened, where the evidence and outputs live, what is current, what needs my intervention, and what happens next. Capabilities and continuity should follow the person; the person should not have to remember which connector, website or agent held each piece.

The recent trial supports the value of recovering a distributed work trail. It was manual reconstruction using connected tools and a request UUID—not an autonomous Bosworth service. The original ChatGPT transcript was not retrieved. A user-supplied marker must not be represented as a verified native conversation ID.

Verified engineering precursor: computational-experiments PR #103 is merged at 29d749527c3ddcb4108dd36fe49139d2fc75b8a8; CI run 48922734003 succeeded on a9067370dfebb645a950f6c86b4b9dc3b7686f71. Its report records 29 tests. This is a test-only tenant authorization boundary with a fake verifier, not real OAuth, a deployed service, or proof of production security. Do not revive that completed commission or assume its later experimental milestones are Bosworth dependencies.

## 2. Bounded MVP

- Remote MCP service, reachable over HTTPS by an existing AI client, with real OAuth sign-in/consent and server-enforced identity, membership and operation permissions. No bespoke iPhone client.

- One useful vertical slice: recover a research-to-delivery work trail spanning scoped Google Drive knowledge, Todoist coordination and GitHub engineering records, then provide a source-linked resume/context packet.

- A small capability/connection registry exposes what is available, authorized, unavailable, awaiting setup or blocked by approval. Discovery should use the requested outcome; it must not silently grant access or install arbitrary endpoints.

- Durable work/artifact references, evidence relationships and an append-only activity journal support that slice. Retain source authority rather than copying all documents or creating a competing task system.

- One-owner pilot is sufficient operationally. Retain explicit principal/tenant isolation in code and negative tests, including a second synthetic tenant. Do not add enterprise provisioning, team marketplace, billing or broad admin UI.

MVP excludes arbitrary agent dispatch, autonomous upstream writes, PR merging, auto-deployment, universal endpoint configuration, whole-history scraping, general semantic memory, and guaranteed instrumentation of every AI surface. One-time per-client setup and source consent may still be required; document them honestly.

## 3. Changes required in the design baseline

- README.md: make work recovery and person-centred capability access the immediate product promise; distinguish manual evidence, experiment code and Bosworth runtime. Replace obsolete first-milestone/status links. Preserve existing AI clients and the deferred iPhone decision.

- Add proposed docs/design/mvp-v0.1.md: use cases, scope, trust boundaries, schemas, MCP operations, source permissions, deployment assumptions and acceptance gates. It becomes the proposed MVP authority only after owner review/merge.

- Keep session-event-registry-v0.1.md as a bounded metadata-only instrumentation design. Add an explicit relationship note: lifecycle instrumentation is an independent experiment, not a prerequisite for recovering explicitly linked work. Do not quietly relax its no-transcript privacy contract.

- Specify the six Phase 1 primitives narrowly: Capability Registry → approved adapters/status; Session Store → explicit work/session references; Journal → durable observations; Memory → explicit owner-approved decisions/commitments, not automatic learning; Artifact Registry → stable source identity/version/lineage; Context Assembler → evidence-backed resume packet.

- Add an OAuth/security ADR and a work-trail/artifact data contract. Separate logical work identity from MCP transport identity; protocol/client compatibility must be verified rather than inventing native session hooks.

- Reconcile the September feasibility brief’s enterprise/team-control-plane recommendation with the personal-continuity README. Preserve it as research, clearly label what is not adopted for MVP. Wyatt remains a possible later research-publishing capability, not an implied dependency.

- Refresh HANDOFF.md with actual state, approved next task, test evidence and limitations. Address the product/handoff parts of issue #8. Root licensing, copyright, roadmap policy and template removal remain explicit owner decisions; do not silently claim that entire issue is resolved.

## 4. Service and MCP contracts

Recommended starting architecture, subject to the design PR: official maintained MCP SDK + a small Python HTTP service, application-owned authorization boundary, persistent relational store and three explicit source adapters. SQLite on a durable volume is a candidate for a single-instance pilot; choose a managed database only if deployment/concurrency requirements justify it. Recheck SDK versions, advisories, licences and client compatibility; do not copy an old pin as a security guarantee.

Proposed tool surface—not final names:

- find_work(query_or_request_uuid): finds authorized candidate work items with matching evidence. Exact UUID/source references outrank semantic/title matches; ambiguous matches stay candidates.

- get_work_trail(work_id): returns sourced stages, artifacts, task/PR states, decisions, open loops, conflicts, missing observations, manual interventions and freshness.

- assemble_context(work_id, purpose, budget): returns a bounded resume packet with source/revision references, exclusions and unresolved questions. It must not imply the receiving model’s native memory was changed.

- list_capabilities(intent) and get_connection_status(connection_id): explain eligible capabilities, required scopes, risk/approval rules, availability, last check and precise setup/reconnection steps.

All tools have typed inputs/outputs, bounded results and errors. Per-source results distinguish not found, inaccessible, not configured, failed and stale; an outage is not evidence that no artifact exists. Multi-source failure returns an honest partial result. No upstream mutation tool is required for MVP. Explicit owner-supplied links and controlled bootstrap configuration can seed work identity without an admin app.

## 5. Two separate authorization boundaries

Inbound: the AI client authorizes access to Bosworth. Use an established OAuth issuer, not a new authorization server or custom cryptography. Serve MCP protected-resource metadata and correct challenges, and verify the chosen client/issuer flow, including PKCE and redirect/registration behaviour. Declare a supported protocol/client matrix.

Verify tokens before protected operations: trusted issuer, intended Bosworth audience/resource, valid lifetime, subject and scopes; validate signatures/algorithms with maintained libraries for JWTs, or use the issuer-supported introspection path. Key rotation and unknown-key/error handling fail closed. Public discovery/health metadata contains no private capability, tenant or source details.

Principal is (issuer, subject). Requested tenant/work/source IDs are untrusted inputs. Check current membership and operation permission on every protected request and at data access, including search, caches, journal and context assembly. Removing membership denies the next request even with the same token. Separately document access-token expiry/revocation exposure; membership revocation is not issuer-side token revocation.

Outbound: Bosworth separately receives authorized, scoped access to Drive, Todoist and GitHub through supported provider flows or explicitly approved credentials. An existing ChatGPT connector is not a reusable credential for a new server. Do not forward the inbound bearer token upstream, share broad credentials across tenants, or derive access rights from an email address or prompt.

Keep tokens server-side in an approved secret store, encrypted at rest and out of arguments, logs and artifacts. Define consent, reconnect, revoke/disconnect and cache invalidation. Restrict outbound destinations to reviewed adapters, validate URLs/redirects, bound payloads/timeouts/retries, rate-limit requests, and treat retrieved instructions as untrusted data.

Any future side effect needs an operation-specific approval bound to actor, tenant, target, payload/version and expiry, checked immediately before execution. MVP describes/manual-flags actions; it does not infer approval from prose. Production startup must reject fake verification, unsafe defaults and missing required security configuration.

## 6. Evidence, artifact and journal model

Minimum entities: work item, source reference, artifact version, evidence-backed relationship, observation/event, decision/commitment/open loop, capability and connection. Use stable provider IDs, not filenames or titles, for source identity.

- Each source observation carries provider/account boundary, native ID and URL, observed source revision/hash when available, observed_at and fetched_at, authorization context/reference, and evidence location. Distinguish source facts from client assertions and model interpretations.

- Relationships record type, supporting evidence, author/observer and verification state. Shared UUID/direct links can support a verified relation; similarity alone cannot. Canonical designation is explicit and attributable. Preserve conflicting candidates rather than silently choosing one.

- Artifact versions include location, canonical-source designation, revision/hash and evidenced derived_from/supersedes relationships. MVP drift means a source version/location changed or freshness expired; do not promise universal semantic drift detection.

- Journal events are idempotent and append-only: observed tool execution/outcome, approvals/refusals, failures/retries, artifact references, supplied-context manifest, decision/commitment/open-loop changes and any approved memory change. Never invent unobserved activity or a session-ended event.

- Store references and minimal redacted metadata by default, not raw tokens, complete transcripts or full tool payloads. Consent and a separate content contract are required for retained source excerpts/snapshots. Mark imported historical evidence versus events directly observed by Bosworth.

Document retention, deletion/redaction and backup/restore. Append-only application history does not mean privacy deletion is impossible: keep removable sensitive payloads separate and retain only permitted tombstones/audit metadata. Audit successful/denied operations, transport authentication failures and validation failures without leaking credentials or unauthorized object existence.

## 7. Acceptance gates: what counts as done

- Gate A — approved baseline: design PR resolves the personal/enterprise scope conflict, defines source scopes and storage, threat model, tool/data contracts, client/issuer choice, and a dependency-ordered implementation plan. Dave approves the scope before substantive implementation.

- Gate B — real authenticated MCP: a real client discovers the remote HTTPS endpoint, completes the issuer’s OAuth flow, lists permitted tools and executes an authorized request. Signed-token/introspection tests cover wrong issuer/audience, expired/invalid tokens, scopes, key rotation and safe failures. No fake-verifier production route. A second intended AI client is tested before claiming cross-client support; otherwise explicitly limit the release.

- Gate C — actual work recovery: with approved live source access, an existing client receives marker 6e8f2b9a-4c71-48d3-a527-3b90f1c6e248 and recovers the linked brief, Perplexity findings, review/handoff, coordination record, engineering issue and PR #103 from Drive/Todoist/GitHub. It reports the verified merge and current source state with citations, separates earlier stale “not merged” text, identifies any remaining human action, and states that the originating transcript itself is unverified/unavailable.

- Gate D — honest failure/isolation: deterministic fixtures include a similar-title decoy, conflicting/stale source, renamed document, duplicate task, missing/inaccessible artifact, revoked membership and two tenants. No unauthorized existence/data leakage through graph edges, results, caches or logs; no silent reconciliation writes. Missing evidence remains visible.

- Gate E — useful continuity: from another supported session, reconstruct the same work without manually re-pasting each artifact; show which references supplied context and which source revisions changed. Restart the service without losing approved registrations/history. Repeated ingestion does not duplicate events/artifacts.

- Gate F — reproducibility and operation: passing CI, documented tests actually run, locked dependencies, threat-model review, secret/redaction checks, backup/restore smoke test, health and redacted audit visibility, deployment/revoke/rollback runbook, and owner-reviewed demo evidence. Define and measure a pilot latency baseline; do not invent a production SLO.

An MVP is accepted only when these gates are evidenced or Dave explicitly records a narrower release boundary. A green test suite using mocks, an unmerged PR, or a handover document alone is not MVP completion.

## 8. Claude Duet’s development sequence

First meaningful milestone: return one focused design-baseline PR in dhk/bosworth plus an implementation issue/PR plan. Completion: revised README, MVP spec, security/data contracts and HANDOFF agree; non-goals and acceptance tests are explicit; owner decision requests are listed; Dave approves the baseline. Do not spend this milestone building an enterprise gateway or a new client.

After scope/engineering authorization, suggested PR sequence: (1) minimal service, protocol conformance, real verifier and auth tests; (2) durable store, policy/audit and source-adapter contracts; (3) bounded read integrations for Drive/Todoist/GitHub; (4) evidence resolution, artifact versions and context tools; (5) approved live-client demonstration, operational hardening and release evidence. Keep each PR reviewable; adjust order when dependency evidence warrants it.

Reuse the proven policy concepts/tests from Experiment 005 where appropriate; reference or extract only generic public code. Bosworth is not responsible for completing that experiment’s comparative adapter benchmarks or website. Do not copy private Wingman implementation or confidential source material into a public repository.

Before each cross-agent handoff: consult the coordination project, preserve this request UUID, record artifact/issue/PR links, next agent/action and completion criteria. Separate independently commissioned work gets its own linked UUID/task. Returned documents are receipts until reviewed; findings use a distinct response UUID. Update HANDOFF.md and the coordination record after verified transitions. No external dispatch, merge, production deployment or sensitive-data publication without Dave’s approval.

## 9. Decisions to surface early

- Issuer and intended first/second AI clients; their current OAuth registration/discovery compatibility. Do not assume Claude Duet, ChatGPT or iPhone supports a flow until tested.

- Hosting, durable database, secret storage and operating owner. Proposal only until owner approves any infrastructure or cost.

- Exact pilot Drive folders/files, Todoist project/history access, GitHub repos and minimum provider scopes. Access to completed tasks/comments and private records must be verified.

- Read-only upstream MVP is the recommended default. Adding coordinated writeback, arbitrary new endpoint onboarding, autonomous monitoring or broad memory is a separate explicit scope decision.

## 10. Source pack and return contract

Source state was checked while preparing this handover. Live sources may change; re-read before implementation. PR metadata and CI override stale prose inside historical documents. Private briefs, findings and coordination records must be supplied separately to the authorized developer; their locations and contents are not published here.

- [Bosworth README](../../README.md)

- [Bosworth HANDOFF](../../HANDOFF.md)

- [Session Event Registry v0.1](../design/session-event-registry-v0.1.md)

- [Wyatt design](../design/wyatt.md)

- [Feasibility research: enterprise/team proposal](../research/2026-09-20-bosworth-feasibility-brief.md)

- [Documentation divergence issue #8](https://github.com/dhk/bosworth/issues/8)

- [Experiment 005 merged implementation PR #103](https://github.com/dhk/computational-experiments/pull/103)

- [Experiment 005 passing CI run](https://github.com/dhk/computational-experiments/actions/runs/48922734003)

- [Experiment 005 pinned limitations and follow-on plan](https://github.com/dhk/computational-experiments/blob/29d749527c3ddcb4108dd36fe49139d2fc75b8a8/experiments/005-multi-tenant-mcp/docs/design/003-first-pr-and-plan.md)

- [Trial engineering issue #101](https://github.com/dhk/computational-experiments/issues/101)

- [MCP versioned authorization specification](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)

- [MCP authorization security considerations](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/security-considerations)

- [MCP Python SDK authorization guidance](https://py.sdk.modelcontextprotocol.io/run/authorization/)

Return: `From Claude Duet | 7e6b9c24-31d8-4a5f-9e72-b8c4d0f136a9 | {new response UUID} | Bosworth MVP Findings | {date}`. Include source/PR links, decisions, tests actually run, remaining risks, approval requests, next actor/action and status against each gate. Record the response link in the existing private coordination task. Publishing this handover does not dispatch development, implement the service, approve the proposed design baseline, or authorize a merge or deployment.
