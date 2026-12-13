"""Numbered, forward-only schema migrations (design §8).

Rules:

* Never edit or reorder a migration once it is on ``main``. Add a new one.
* Migration 1 holds the identity, work, source, journal and audit tables that PR 3
  needs. Migration 2 (PR 4) adds connections, sealed credentials and pack enablement.
  Migration 3 (PR 7) adds the artifact registry: versions, observations, each
  source's last fetch outcome, relationships with their evidence, each work's
  last trail resolution, and the routing-miss log. Notes arrive with the PR that
  uses them (design §17).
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
    (
        3,
        """
        -- One row per distinct state of a source object. Sources without revisions
        -- (Todoist) are versioned by a hash of what Bosworth extracts, never the body.
        CREATE TABLE artifact_versions (
            version_id    TEXT PRIMARY KEY,
            tenant_id     TEXT NOT NULL REFERENCES tenants (tenant_id),
            source_ref_id TEXT NOT NULL REFERENCES source_refs (source_ref_id),
            revision      TEXT,
            content_hash  TEXT,
            title         TEXT NOT NULL,
            location      TEXT,
            observed_at   TEXT NOT NULL,
            fetched_at    TEXT NOT NULL,
            origin        TEXT NOT NULL CHECK (origin IN ('observed', 'imported'))
        ) STRICT;
        CREATE UNIQUE INDEX artifact_versions_identity ON artifact_versions
            (tenant_id, source_ref_id, ifnull(revision, ''), ifnull(content_hash, ''));

        -- Typed facts per version. A repeat observation of the same version moves
        -- fetched_at forward instead of adding a row (AT-E4).
        CREATE TABLE observations (
            obs_id        TEXT PRIMARY KEY,
            tenant_id     TEXT NOT NULL REFERENCES tenants (tenant_id),
            source_ref_id TEXT NOT NULL REFERENCES source_refs (source_ref_id),
            version_id    TEXT REFERENCES artifact_versions (version_id),
            kind          TEXT NOT NULL,
            facts_json    TEXT NOT NULL,
            provenance    TEXT NOT NULL CHECK (
                provenance IN ('source_fact', 'owner_assertion', 'document_assertion')
            ),
            connection_id TEXT,
            observed_at   TEXT NOT NULL,
            fetched_at    TEXT NOT NULL,
            -- Rises with every read of the artifact, so the current state is the last
            -- one read even when two reads share a timestamp.
            fetch_seq     INTEGER NOT NULL,
            UNIQUE (tenant_id, source_ref_id, version_id, provenance)
        ) STRICT;
        CREATE INDEX observations_source ON observations (tenant_id, source_ref_id);

        -- The last fetch outcome per source (§13). 'unavailable' is an outage: the
        -- artifact's freshness stays unknown until a good read.
        CREATE TABLE source_status (
            source_ref_id TEXT PRIMARY KEY REFERENCES source_refs (source_ref_id),
            tenant_id     TEXT NOT NULL REFERENCES tenants (tenant_id),
            status        TEXT NOT NULL CHECK (
                status IN ('ok', 'not_found', 'inaccessible', 'unavailable')
            ),
            checked_at    TEXT NOT NULL
        ) STRICT;

        -- The last live resolution of a work item's trail: when it ran and what it
        -- left open, so a cached trail never reads as more complete than it was.
        CREATE TABLE trail_resolutions (
            work_id      TEXT PRIMARY KEY REFERENCES work_items (work_id),
            tenant_id    TEXT NOT NULL REFERENCES tenants (tenant_id),
            resolved_at  TEXT NOT NULL,
            complete     INTEGER NOT NULL CHECK (complete IN (0, 1)),
            missing_json TEXT NOT NULL,
            outside_json TEXT NOT NULL
        ) STRICT;

        CREATE TABLE relationships (
            rel_id       TEXT PRIMARY KEY,
            tenant_id    TEXT NOT NULL REFERENCES tenants (tenant_id),
            from_ref     TEXT NOT NULL REFERENCES source_refs (source_ref_id),
            to_ref       TEXT NOT NULL REFERENCES source_refs (source_ref_id),
            type         TEXT NOT NULL CHECK (type IN (
                'links_to', 'mentions_identifier', 'derived_from', 'supersedes',
                'duplicate_candidate'
            )),
            verification TEXT NOT NULL CHECK (
                verification IN ('verified', 'asserted', 'candidate', 'conflicting')
            ),
            observer     TEXT NOT NULL CHECK (observer IN ('resolver', 'owner')),
            created_at   TEXT NOT NULL,
            UNIQUE (tenant_id, from_ref, to_ref, type)
        ) STRICT;

        CREATE TABLE relationship_evidence (
            rel_id    TEXT NOT NULL REFERENCES relationships (rel_id),
            obs_id    TEXT NOT NULL REFERENCES observations (obs_id),
            tenant_id TEXT NOT NULL REFERENCES tenants (tenant_id),
            PRIMARY KEY (rel_id, obs_id)
        ) STRICT;

        -- find_work queries that found nothing or found a tie (§7.1). Never the text.
        CREATE TABLE routing_misses (
            miss_id          TEXT PRIMARY KEY,
            tenant_id        TEXT NOT NULL REFERENCES tenants (tenant_id),
            at               TEXT NOT NULL,
            reason           TEXT NOT NULL CHECK (reason IN ('no_candidate', 'ambiguous')),
            query_hash       TEXT NOT NULL,
            query_length     INTEGER NOT NULL,
            matched_patterns TEXT NOT NULL,
            actors_tried     TEXT NOT NULL,
            result_counts    TEXT NOT NULL
        ) STRICT;
        CREATE INDEX routing_misses_tenant ON routing_misses (tenant_id, at);
        """,
    ),
)
