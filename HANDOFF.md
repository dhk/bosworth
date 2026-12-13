# Handoff

## Current state — 2026-12-12

**Active branch:** `feat/pr5-deploy` (PR 5, against `main`)
**Request UUID:** `7e6b9c24-31d8-4a5f-9e72-b8c4d0f136a9`

The [MVP v0.1 design baseline](docs/design/mvp-v0.1.md) answers the handover
below. It defines the architecture, the five read-only MCP tools, inbound
OAuth through an established issuer, outbound scoped read-only credentials,
the permission model, credential handling, data contracts, failure behaviour,
the minimum journal, Artifact Registry and context assembly, acceptance tests
for Gates A–F, and an eleven-PR implementation plan.

The owner approved the baseline on 2026-12-12 (decisions D1–D17, design
§16.1). PR 1 adds the skeleton: `pyproject.toml` and `uv.lock` (Python 3.12,
`mcp==2.3.0`), CI (ruff, pytest, pip-audit, gitleaks history scan), a
fail-closed configuration loader with production startup refusal (AT-B5),
`GET /healthz`, and the root MIT `LICENSE` (D13). PRs #12, #13 and #14 (PR 1)
were merged into `main` on 2026-12-12; nothing is deployed.

PR 2 adds inbound sign-in (design §5): `/mcp` (MCP SDK stateless streamable
HTTP, no tools yet) behind a bearer gate with an RS256 JWT verifier, JWKS
caching with a once-a-minute refetch limit, protected-resource metadata,
401/403 challenges, query-string token refusal and a per-principal rate limit.
Tests use a local test issuer with its own RSA keys (AT-B1–B3, AT-F6). No
AuthKit account or real credentials are used. New settings:
`BOSWORTH_JWKS_URL` (required with `authkit_jwks`) and
`BOSWORTH_RATE_LIMIT_PER_MINUTE` (default 60). PR 2 was merged into `main` on
2026-12-12.

PR 3 adds the store and access rules (design §5.4, §8–§10): numbered
forward-only SQLite migrations (WAL, foreign keys, `STRICT` tables, database
file created 0600); `authorize()` reading membership live on every call and the
only MCP path to a `TenantScope`; tenant-scoped store functions for tenants,
members, work items, identifiers and source references; a durable audit sink
with 180-day pruning; an idempotent journal keyed by SHA-256; and the operator
CLI `bosworth admin` (`migrate`, `add-tenant`, `list-tenants`, `add-member`,
`revoke-member`, `list-members`, `add-work`, `prune-audit`) with the database
path from `--db` or `BOSWORTH_DB_PATH`. The policy and audit code is adapted
from Experiment 005 with attribution (D14). Tests: AT-D6, AT-D7, AT-D8, AT-E3
and AT-E4 at store level. The MCP app does not open the database yet; the
capability tools in PR 4 wire it in. PR 3 was merged into `main` on 2026-12-12.
PR 4 was merged into `main` on 2026-12-12.

PR 4 adds sources and the first tools (design §7.4, §7.5, §12, §12.1):
strict YAML actor manifests for Todoist, GitHub and Drive under
`src/bosworth/manifests/actors/`, the `agent-coordination` work pack under
`manifests/packs/`, a registry that loads them and checks each adapter against
its manifest, a bounded egress client (manifest hosts only, GET/HEAD, no
redirects, size and time limits, retries, per-source rate limit), an AES-256-GCM
credential vault with a log scrubber, connection and pack tables (migration 2),
and the read-only MCP tools `list_capabilities` and `get_connection_status`.
New operator commands: `connect` (credential from stdin), `disconnect`,
`list-connections`, `enable-pack --allow ACTOR=VALUE`, `disable-pack`,
`list-packs`. New settings: `BOSWORTH_DB_PATH` (required in production) and
`BOSWORTH_VAULT_KEY_FILE` (defaults to the systemd credential
`bosworth-vault-key`). No adapter ships yet, so every source reads as
`unavailable`; Todoist is PR 6. Tests cover AT-D9, AT-D10, AT-D13 and AT-D16
with fake adapters.

The order after PR 5 is Todoist first (owner, 2026-12-12): PR 6 Todoist, PR 7
resolver and trail recovery on Todoist alone, PR 8 GitHub, PR 9 Drive, PR 10
assembler, PR 11 live acceptance.

PR 5 deploys on lobster (design §4 Deployment, D4–D6): systemd units and an
admin wrapper in `deploy/`, the env file template, and `docs/runbook.md`
(deploy, update and roll back, backups and restore, revocation,
troubleshooting). The resource URL may now carry one mount segment
(`https://<host>.ts.net/bosworth/mcp`) because Funnel shares port 443 by path
and strips it; the 401 then advertises metadata inside the mount. New operator
commands: `backup` (AES-256-GCM, key derived from the vault key, 14 kept),
`restore` (into a fresh path only), `audit-tail`. A deploy smoke test found
that the log scrubber broke uvicorn's access log; it now keeps log arguments
when that is safe. Tests: AT-F4 (restore passes AT-E3), mount discovery, deploy
files. AT-B4 is a live check on lobster (runbook 1i).

**Next task:** PR 5 review and merge, then the owner runs runbook section 1 on
lobster and signs in from Claude (AT-B4; also settles design §18 Q3). Then PR 6
(Todoist adapter).

**Completion criterion for the baseline (met 2026-12-12):** Gate A in the design baseline —
owner approval, and README, HANDOFF and the baseline agreeing on promise,
scope, non-goals and next step.

**Not authorized by this document:** merging, deployment, credentials,
live-data access, spending, or dispatching other agents.

### Watch points

1. Experiment 005 is test-only authorization evidence, not completed OAuth.
2. The Todoist personal token (D8) can write; the adapter must stay
   read-only, proven by AT-D14.
3. Whether the issuer puts a usable custom scope in tokens for dynamically
   registered clients is unverified (design §18).
4. Gate C live evidence contains private material and stays out of this
   public repository.
5. Repository settings (branch protection) remain unverified.

## MVP development handover — 2026-12-11

Read the [Bosworth MVP development handover for Claude Duet](docs/handoffs/bosworth-mvp-development.md)
for the proposed remote MCP service, real OAuth, scoped source integrations,
evidence-backed work recovery, acceptance gates, and development sequence.

**Task given by the handover (now answered by the design baseline above):**
Claude Duet returns a focused design-baseline PR and a dependency-ordered
implementation plan for owner approval. This handover is
prepared for review; publishing it does not verify agent receipt or authorize
implementation, merging, credentials, live-data access, or deployment.

The handover distinguishes the manually reconstructed work trail from an
implemented Bosworth runtime, and Experiment 005's test-only authorization
boundary from real OAuth. The bespoke iPhone client remains deferred.

The September 12 snapshot below is retained as historical context, including
the metadata-only Session Event Registry experiment. Its “What's next” section
is not an instruction to skip the proposed MVP scope/design review.

## Previous handoff snapshot — 2026-09-12

**Last updated:** 2026-09-12  
**Active branch:** `docs/session-event-registry-v0.1`  
**Tracking issue:** [#1 — Establish the Session Event Registry v0.1 experiment](https://github.com/dhk/bosworth/issues/1)

Read this file and
[`docs/design/session-event-registry-v0.1.md`](docs/design/session-event-registry-v0.1.md)
before beginning work.

This file is the living statement of current state. Update it at the end of
each working session. Permanent rationale belongs under `docs/design/`.

## Current state

Bosworth is a product hypothesis with one bounded technical design. The
repository does not yet contain an implemented service, database, client
producer, automated test, or supported integration.

The canonical v0.1 design specifies:

- an append-only Session Event Registry;
- four event types: start, interaction, heartbeat, and end;
- SQLite as the initial store;
- metadata-only recording with no conversation content;
- derived `active` and `stale` state;
- idempotency through producer-generated event IDs;
- explicit handling of missing, duplicate, late, and partially observed events.

Phase 1 remains a broader continuity runtime: Session Store, Journal, Memory,
Artifact Registry, Context Assembler, Capability Registry, and MCP/API
integration. Those components are planned, not implemented.

A bespoke iPhone client remains deferred. Existing AI clients should remain the
interface until evidence shows that this is insufficient.

## What's next

Implement the smallest local vertical slice against **Claude Code CLI only**:

1. Create a SQLite-backed registry with `POST /events`,
   `GET /sessions/{session_id}/events`, and `GET /sessions/active`.
2. Create a deliberately simple producer or test harness that emits the four
   lifecycle events for one session.
3. Run the “Hello Bosworth” / “Hello Angel” acceptance test.
4. Assert that the ordered session history is correct and that neither message
   string exists in the database.
5. Record which observations came from real Claude Code hooks and which were
   simulated by the harness.

Do not begin memory, semantic extraction, the Artifact Registry, or additional
client surfaces in this slice.

## Completion criterion

A reproducible command starts the registry, runs one instrumented or simulated
Claude Code session, retrieves the expected lifecycle, and verifies that
conversation content was not stored. The README must then be updated to
distinguish exactly what passed from what remains simulated or unverified.

## Known issues / watch points

1. **Instrumentation is unproven** — the design intentionally does not claim
   that Claude Code, Desktop, web, or iPhone exposes the required hooks.
2. **Session identity may be observer-local** — a generated identifier must not
   be presented as a native product conversation ID.
3. **An absent end signal is uncertainty** — derive `stale`; never invent
   `SESSION_ENDED`.
4. **Delivery guarantees vary by surface** — claim at-least-once delivery only
   where durable local queuing is actually available.
5. **Repository settings are not yet verified** — the inherited template
   documents recommended branch protection, but that does not prove the setting
   is enabled.

## Open questions

- Which Claude Code mechanism can observe session start, interaction, and end?
- Is a stable native session identifier exposed?
- Can the producer distinguish completed interactions from streaming activity?
- Can a hook emit externally without capturing message content?
- What timeout should turn an apparently active session into `stale`?
- Which security and privacy constraints apply to local observation?
- How should logical conversation identity be preserved if a conversation moves
  between clients or devices?
