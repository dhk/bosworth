# Bosworth

**A personal capability and continuity layer for AI agents.**

Bosworth is intended to let a person move between Claude, ChatGPT, coding
agents, devices, and underlying systems without repeatedly reconstructing
context or losing track of work products. Existing AI applications remain the
conversational interface; Bosworth supplies durable continuity and controlled
access to capabilities behind them.

The core proposition is:

> **Start anywhere. Bosworth knows where you left off.**

Bosworth is not primarily a chat client or an MCP aggregator. MCP and APIs are
the adaptor layer. The durable product is the continuity layer.

## Status

Bosworth's design baseline is approved and implementation has started. The
code so far has configuration checks, a health endpoint, a signed-in `/mcp`
endpoint tested against a local test issuer only, and a SQLite store with
tenant-scoped access rules, audit records, an idempotent journal and an operator
CLI. Sources are described by manifests (Todoist, GitHub, Drive) and grouped into
one work pack; credentials are stored encrypted; two read-only tools report what
is connected. No source adapter, no live issuer and no supported client
integration exist yet. Three kinds of evidence exist and should not be confused:

| Evidence | What it shows | What it does not show |
|---|---|---|
| Manually reconstructed work trail (see the [MVP handover](docs/handoffs/bosworth-mvp-development.md)) | The cross-system recovery problem is real and a trail can be followed by hand | That Bosworth can recover it |
| Experiment 005 in `dhk/computational-experiments` | An application-owned tenant authorization pattern, tested against a fake verifier | Real OAuth, client interoperability or production security |
| This repository's design documents | Proposed contracts | Any implemented behaviour |

- [x] Product hypothesis and Phase 1 boundaries defined
- [x] Minimal Session Event Registry v0.1 specified (independent experiment)
- [x] MVP development handover prepared
- [x] [MVP v0.1 design baseline](docs/design/mvp-v0.1.md) approved by the owner (2026-12-12)
- [x] Skeleton: CI, locked dependencies, fail-closed configuration, `/healthz` (PR 1)
- [x] Inbound sign-in: JWT verifier, metadata, challenges, scope, rate limit (PR 2)
- [x] Store and access rules: migrations, membership, tenant scope, audit, journal,
  operator CLI (PR 3)
- [x] Source manifests, work pack, credential vault, `list_capabilities` and
  `get_connection_status` (PR 4)
- [ ] Deploy on lobster: systemd, Tailscale Funnel, AuthKit, encrypted backups,
  [runbook](docs/runbook.md) (PR 5)
- [ ] Authenticated remote MCP server reachable from an existing AI client
- [ ] Read-only Drive, Todoist and GitHub adapters
- [ ] Evidence-backed work-trail recovery and context assembly pass the
  acceptance gates in the design baseline

## MVP v0.1

The MVP promise:

> From an existing AI client, recover my work across systems, explain its
> current state with evidence, and identify the next action or manual
> intervention.

The [design baseline](docs/design/mvp-v0.1.md) specifies a remote HTTPS MCP
server with real OAuth, five read-only tools, scoped read-only Drive, Todoist
and GitHub integrations, durable storage with tenant isolation and audit
records, measurable acceptance tests, and a dependency-ordered implementation
plan. The owner approved it on 2026-12-12.

## Phase 1

Phase 1 is a service/runtime exposing six related primitives:

| Primitive | Question it answers |
|---|---|
| Capability Registry | What can my agents access and do? |
| Session Store | What happened during a particular interaction? |
| Journal | What significant things happened over time? |
| Memory | What should the system currently remember or believe? |
| Artifact Registry | What exists, which instance is canonical, and where does it live? |
| Context Assembler | What does this interaction need to know right now? |

MVP v0.1 implements each primitive only as far as work recovery needs; the
[design baseline](docs/design/mvp-v0.1.md#31-phase-1-primitives-narrowed)
gives the narrowed meaning of each.

## Architecture direction

```text
Claude / ChatGPT / CLI / IDE
             |
          Bosworth
             |
   continuity + capabilities
             |
       MCP / APIs / tools
             |
       user's systems
```

Existing AI clients remain the interface initially. A bespoke iPhone client is
explicitly deferred until the service proves that current clients cannot
provide the required experience.

Secure capability access must eventually make authentication, permissions,
risk level, approval requirements, and availability inspectable. MCP is the
preferred adaptor protocol, but Bosworth must not depend on MCP being the only
integration mechanism.

## Session Event Registry experiment

[Session Event Registry v0.1](docs/design/session-event-registry-v0.1.md)
defines a metadata-only, append-only event stream for:

- `SESSION_STARTED`
- `INTERACTION_OCCURRED`
- `SESSION_HEARTBEAT`
- `SESSION_ENDED`

Success means another process can establish that a session existed and that a
human interaction occurred within it. It does **not** mean Bosworth can yet
remember, summarize, or continue that session. This experiment is independent
of MVP v0.1 and is not a prerequisite for recovering explicitly linked work.

## Privacy boundary

The v0.1 registry records mechanics, not conversation content. The “Hello
Bosworth” acceptance test must prove that lifecycle events are observable while
the event database contains neither the human message nor the assistant reply.

MVP v0.1 persists identifiers, links, revisions and typed facts from source
systems, not document or message bodies. Future transcript, memory, and
content systems require separate data contracts and privacy policies.

## Development

Requires [uv](https://docs.astral.sh/uv/) and Python 3.12.

```sh
uv sync --locked
uv run ruff check . && uv run ruff format --check .
uv run pytest
```

Configuration comes from environment variables and defaults to production
rules; see `src/bosworth/config.py`. A local check:

```sh
BOSWORTH_ENV=development \
BOSWORTH_ISSUER=http://127.0.0.1:9000 \
BOSWORTH_RESOURCE_URL=http://127.0.0.1:8080/mcp \
BOSWORTH_JWKS_URL=http://127.0.0.1:9000/oauth2/jwks \
uv run bosworth check-config
```

## Project continuity

Read [HANDOFF.md](HANDOFF.md) before starting work. It is the living statement
of current state, the next task, and known watch points. Standing design
decisions belong under `docs/design/`.

## License

MIT (owner decision D13). See [LICENSE](LICENSE). `template/LICENSE` keeps
its placeholder for projects started from the template.
