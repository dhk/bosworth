"""Numbered, forward-only schema migrations (design §8).

Rules:

* Never edit or reorder a migration once it is on ``main``. Add a new one.
* Migration 1 holds the identity, work, source, journal and audit tables that PR 3
  needs. Migration 2 (PR 4) adds connections, sealed credentials and pack enablement.
  Artifact versions, observations, relationships and notes arrive with the PRs that
  use them (design §17), as later migrations.
* Tables are ``STRICT`` so SQLite rejects values of the wrong type instead of storing
  them silently. Every tenant-owned table carries ``tenant_id``.
"""

from __future__ import annotations

MIGRATIONS: tuple[tuple[int, str], ...] = (
    (
        1,
        """
        CREATE TABLE tenants (
            tenant_id   TEXT PRIMARY KEY,
            name        TEXT NOT NULL,
            created_at  TEXT NOT NULL
        ) STRICT;

        CREATE TABLE principals (
            principal_id TEXT PRIMARY KEY,
            issuer       TEXT NOT NULL,
            subject      TEXT NOT NULL,
            created_at   TEXT NOT NULL,
            UNIQUE (issuer, subject)
        ) STRICT;

        CREATE TABLE memberships (
            tenant_id    TEXT NOT NULL REFERENCES tenants (tenant_id),
            principal_id TEXT NOT NULL REFERENCES principals (principal_id),
            role         TEXT NOT NULL CHECK (role IN ('owner')),
            created_at   TEXT NOT NULL,
            revoked_at   TEXT,
            PRIMARY KEY (tenant_id, principal_id)
        ) STRICT;

        CREATE TABLE work_items (
            work_id              TEXT PRIMARY KEY,
            tenant_id            TEXT NOT NULL REFERENCES tenants (tenant_id),
            title                TEXT NOT NULL,
            created_by_principal TEXT NOT NULL,
            created_at           TEXT NOT NULL
        ) STRICT;
        CREATE INDEX work_items_tenant ON work_items (tenant_id);

        CREATE TABLE work_identifiers (
            tenant_id TEXT NOT NULL REFERENCES tenants (tenant_id),
            work_id   TEXT NOT NULL REFERENCES work_items (work_id),
            kind      TEXT NOT NULL CHECK (kind IN ('request_uuid', 'response_uuid', 'label')),
            value     TEXT NOT NULL,
            UNIQUE (tenant_id, kind, value)
        ) STRICT;

        CREATE TABLE source_refs (
            source_ref_id    TEXT PRIMARY KEY,
            tenant_id        TEXT NOT NULL REFERENCES tenants (tenant_id),
            provider         TEXT NOT NULL,
            account_boundary TEXT NOT NULL,
            native_id        TEXT NOT NULL,
            kind             TEXT NOT NULL,
            url              TEXT,
            first_seen_at    TEXT NOT NULL,
            UNIQUE (tenant_id, provider, account_boundary, native_id)
        ) STRICT;

        CREATE TABLE work_sources (
            tenant_id       TEXT NOT NULL REFERENCES tenants (tenant_id),
            work_id         TEXT NOT NULL REFERENCES work_items (work_id),
            source_ref_id   TEXT NOT NULL REFERENCES source_refs (source_ref_id),
            attached_by     TEXT NOT NULL CHECK (attached_by IN ('owner', 'resolver')),
            evidence_obs_id TEXT,
            PRIMARY KEY (work_id, source_ref_id)
        ) STRICT;

        CREATE TABLE journal_events (
            event_id        TEXT PRIMARY KEY,
            tenant_id       TEXT NOT NULL REFERENCES tenants (tenant_id),
            idempotency_key TEXT NOT NULL,
            type            TEXT NOT NULL,
            subject_ref     TEXT NOT NULL,
            origin          TEXT NOT NULL CHECK (origin IN ('observed', 'imported')),
            actor           TEXT,
            summary_json    TEXT NOT NULL,
            occurred_at     TEXT NOT NULL,
            recorded_at     TEXT NOT NULL,
            UNIQUE (tenant_id, idempotency_key)
        ) STRICT;

        CREATE TABLE journal_payloads (
            event_id     TEXT PRIMARY KEY REFERENCES journal_events (event_id),
            tenant_id    TEXT NOT NULL REFERENCES tenants (tenant_id),
            payload_json TEXT,
            redacted_at  TEXT
        ) STRICT;

        CREATE TABLE audit_events (
            audit_id         TEXT PRIMARY KEY,
            at               TEXT NOT NULL,
            issuer           TEXT,
            subject          TEXT,
            tenant_id        TEXT,
            operation        TEXT NOT NULL,
            decision         TEXT NOT NULL CHECK (decision IN ('allow', 'deny')),
            reason           TEXT NOT NULL,
            correlation_id   TEXT,
            transport_status INTEGER
        ) STRICT;
        CREATE INDEX audit_events_at ON audit_events (at);
        """,
    ),
    (
        2,
        """
        -- Stored check outcome. The status a caller sees (connected, expiring, expired,
        -- revoked, error, not_configured) is derived from this and expires_at.
        CREATE TABLE connections (
            connection_id    TEXT PRIMARY KEY,
            tenant_id        TEXT NOT NULL REFERENCES tenants (tenant_id),
            provider         TEXT NOT NULL,
            account_boundary TEXT NOT NULL,
            status           TEXT NOT NULL CHECK (
                status IN ('unchecked', 'ok', 'unauthorized', 'unreachable', 'revoked')
            ),
            scopes_json      TEXT NOT NULL,
            last_checked_at  TEXT,
            check_claimed_at TEXT,
            last_ok_at       TEXT,
            expires_at       TEXT,
            created_at       TEXT NOT NULL,
            revoked_at       TEXT
        ) STRICT;
        CREATE INDEX connections_tenant ON connections (tenant_id);
        CREATE UNIQUE INDEX connections_one_active
            ON connections (tenant_id, provider) WHERE revoked_at IS NULL;

        -- AES-256-GCM ciphertext; associated data is tenant_id|connection_id.
        CREATE TABLE credentials (
            connection_id TEXT PRIMARY KEY REFERENCES connections (connection_id),
            tenant_id     TEXT NOT NULL REFERENCES tenants (tenant_id),
            ciphertext    BLOB NOT NULL,
            nonce         BLOB NOT NULL CHECK (length(nonce) = 12),
            key_version   INTEGER NOT NULL,
            created_at    TEXT NOT NULL
        ) STRICT;

        CREATE TABLE pack_enablements (
            tenant_id  TEXT NOT NULL REFERENCES tenants (tenant_id),
            pack_id    TEXT NOT NULL,
            enabled_by TEXT NOT NULL,
            enabled_at TEXT NOT NULL,
            PRIMARY KEY (tenant_id, pack_id)
        ) STRICT;

        CREATE TABLE pack_allowlist (
            tenant_id TEXT NOT NULL,
            pack_id   TEXT NOT NULL,
            actor_id  TEXT NOT NULL,
            value     TEXT NOT NULL,
            PRIMARY KEY (tenant_id, pack_id, actor_id, value),
            FOREIGN KEY (tenant_id, pack_id)
                REFERENCES pack_enablements (tenant_id, pack_id) ON DELETE CASCADE
        ) STRICT;
        """,
    ),
)
