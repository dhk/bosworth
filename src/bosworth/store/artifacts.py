"""The artifact registry: versions, observations, relationships and misses (design §8).

An *artifact* is a ``source_refs`` row: one object in one source, whatever its title.
What Bosworth learns about it is kept here:

* ``artifact_versions``: one row per distinct state. A source without revisions is
  versioned by ``content_hash``, a SHA-256 over what the resolver extracted (title,
  link, typed state, identifiers, and a hash of the body). The body itself is never
  stored (§10).
* ``observations``: the typed facts of a version, with when they were first seen and
  last fetched. Seeing the same version again moves ``fetched_at`` forward and adds no
  row, so resolving unchanged sources again leaves every count unchanged (AT-E4).
* ``source_status``: the last fetch outcome, ``ok``, ``not_found``, ``inaccessible`` or
  ``unavailable`` (an outage). A failed fetch never deletes a version (AT-D5).
* ``relationships`` and ``relationship_evidence``: typed edges between artifacts, each
  with its verification state and the observations that support it.
* ``trail_resolutions``: when a work's trail was last resolved live and what that left
  open (missing links, links outside the pack, an incomplete result).
* ``routing_misses``: ``find_work`` queries that found nothing or a tie, recorded as a
  hash and a length, never the text (AT-D15).

Every function takes a ``TenantScope`` and filters on its tenant. Writes need a scope
that may record observations (``journal.RECORDING_OPERATIONS``).
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass

from bosworth.policy import TenantScope
from bosworth.store import journal
from bosworth.store.db import transaction, utc_now

RELATIONSHIP_TYPES: frozenset[str] = frozenset(
    {"links_to", "mentions_identifier", "derived_from", "supersedes", "duplicate_candidate"}
)
VERIFICATIONS: frozenset[str] = frozenset({"verified", "asserted", "candidate", "conflicting"})
FETCH_STATUSES: frozenset[str] = frozenset({"ok", "not_found", "inaccessible", "unavailable"})
MISS_REASONS: frozenset[str] = frozenset({"no_candidate", "ambiguous"})


@dataclass(frozen=True, slots=True)
class Observed:
    """What one ``record_observation`` call did."""

    version_id: str
    obs_id: str
    new_version: bool  # a state not seen before for this artifact
    changed: bool  # a new version of an artifact that already had one


@dataclass(frozen=True, slots=True)
class Current:
    """The latest observation of an artifact."""

    source_ref_id: str
    version_id: str
    obs_id: str
    title: str
    location: str | None
    facts: dict[str, object]
    observed_at: str
    fetched_at: str


@dataclass(frozen=True, slots=True)
class Relationship:
    rel_id: str
    from_ref: str
    to_ref: str
    type: str
    verification: str
    evidence: tuple[str, ...]


def _require(scope: TenantScope) -> None:
    if scope.operation not in journal.RECORDING_OPERATIONS:
        raise PermissionError(f"scope for {scope.operation} cannot record observations")


def _own(conn: sqlite3.Connection, scope: TenantScope, source_ref_id: str) -> None:
    """Refuse a reference that is not this tenant's: every write is keyed on it."""
    row = conn.execute(
        "SELECT 1 FROM source_refs WHERE tenant_id = ? AND source_ref_id = ?",
        (scope.tenant_id, source_ref_id),
    ).fetchone()
    if row is None:
        raise ValueError("not this tenant's artifact")


def _json(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def content_hash(
    *,
    title: str,
    location: str | None,
    facts: Mapping[str, object],
    body: str,
) -> str:
    """SHA-256 over the extracted state, with the body only as its own hash."""
    body_hash = hashlib.sha256(body.encode()).hexdigest()
    return hashlib.sha256(_json([title, location, dict(facts), body_hash]).encode()).hexdigest()


def record_observation(
    conn: sqlite3.Connection,
    scope: TenantScope,
    *,
    source_ref_id: str,
    kind: str,
    title: str,
    location: str | None,
    facts: Mapping[str, object],
    body: str = "",
    revision: str | None = None,
    connection_id: str | None = None,
    now: str | None = None,
) -> Observed:
    """Record that the artifact was seen in this state. Idempotent per state.

    ``now`` is the service clock's time (RFC 3339 UTC); it defaults to the wall clock.
    """
    _require(scope)
    digest = content_hash(title=title, location=location, facts=facts, body=body)
    now = now or utc_now()
    with transaction(conn):
        _own(conn, scope, source_ref_id)
        had_version = (
            conn.execute(
                "SELECT 1 FROM artifact_versions WHERE tenant_id = ? AND source_ref_id = ? LIMIT 1",
                (scope.tenant_id, source_ref_id),
            ).fetchone()
            is not None
        )
        cur = conn.execute(
            "INSERT INTO artifact_versions (version_id, tenant_id, source_ref_id, revision,"
            " content_hash, title, location, observed_at, fetched_at, origin)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'observed') ON CONFLICT DO NOTHING",
            (
                f"vr_{uuid.uuid4().hex}",
                scope.tenant_id,
                source_ref_id,
                revision,
                digest,
                title,
                location,
                now,
                now,
            ),
        )
        new_version = cur.rowcount == 1
        version_id = conn.execute(
            "SELECT version_id FROM artifact_versions WHERE tenant_id = ? AND source_ref_id = ?"
            " AND ifnull(revision, '') = ifnull(?, '') AND content_hash = ?",
            (scope.tenant_id, source_ref_id, revision, digest),
        ).fetchone()["version_id"]
        if not new_version:
            conn.execute(
                "UPDATE artifact_versions SET fetched_at = ? WHERE version_id = ?",
                (now, version_id),
            )
        conn.execute(
            "INSERT INTO observations (obs_id, tenant_id, source_ref_id, version_id, kind,"
            " facts_json, provenance, connection_id, observed_at, fetched_at, fetch_seq)"
            " VALUES (?, ?, ?, ?, ?, ?, 'source_fact', ?, ?, ?,"
            " (SELECT ifnull(max(fetch_seq), 0) + 1 FROM observations"
            "  WHERE tenant_id = ? AND source_ref_id = ?))"
            " ON CONFLICT (tenant_id, source_ref_id, version_id, provenance)"
            " DO UPDATE SET fetched_at = excluded.fetched_at, fetch_seq = excluded.fetch_seq",
            (
                f"ob_{uuid.uuid4().hex}",
                scope.tenant_id,
                source_ref_id,
                version_id,
                kind,
                _json(dict(facts)),
                connection_id,
                now,
                now,
                scope.tenant_id,
                source_ref_id,
            ),
        )
        obs_id = conn.execute(
            "SELECT obs_id FROM observations WHERE tenant_id = ? AND source_ref_id = ?"
            " AND version_id = ? AND provenance = 'source_fact'",
            (scope.tenant_id, source_ref_id, version_id),
        ).fetchone()["obs_id"]
        _set_status(conn, scope, source_ref_id, "ok", now)
        subject = f"source:{source_ref_id}"
        summary = {"kind": kind, "version_id": version_id}
        journal.append_event(
            conn, scope, event_type="source_observed", subject_ref=subject, basis=version_id,
            summary=summary,
        )  # fmt: skip
        changed = new_version and had_version
        if changed:
            journal.append_event(
                conn, scope, event_type="version_changed", subject_ref=subject,
                basis=version_id, summary=summary,
            )  # fmt: skip
    return Observed(version_id, obs_id, new_version, changed)


def _set_status(
    conn: sqlite3.Connection, scope: TenantScope, source_ref_id: str, status: str, now: str
) -> None:
    conn.execute(
        "INSERT INTO source_status (source_ref_id, tenant_id, status, checked_at)"
        " VALUES (?, ?, ?, ?) ON CONFLICT (source_ref_id)"
        " DO UPDATE SET status = excluded.status, checked_at = excluded.checked_at"
        " WHERE source_status.tenant_id = excluded.tenant_id",
        (source_ref_id, scope.tenant_id, status, now),
    )


def record_fetch_failure(
    conn: sqlite3.Connection,
    scope: TenantScope,
    source_ref_id: str,
    status: str,
    *,
    now: str | None = None,
) -> None:
    """The source said the object is gone (``not_found``), refused it
    (``inaccessible``), or could not be read (``unavailable``, an outage). Earlier
    versions and observations are kept."""
    _require(scope)
    if status not in FETCH_STATUSES - {"ok"}:
        raise ValueError(f"unknown fetch failure: {status}")
    with transaction(conn):
        _own(conn, scope, source_ref_id)
        current = latest(conn, scope, source_ref_id)
        _set_status(conn, scope, source_ref_id, status, now or utc_now())
        journal.append_event(
            conn,
            scope,
            event_type="source_fetch_failed",
            subject_ref=f"source:{source_ref_id}",
            # Once per failure per last-known version: a repeat adds nothing.
            basis=f"{status}:{current.version_id if current else 'none'}",
            summary={"status": status},
        )


def fetch_status(conn: sqlite3.Connection, scope: TenantScope, source_ref_id: str) -> str | None:
    row = conn.execute(
        "SELECT status FROM source_status WHERE tenant_id = ? AND source_ref_id = ?",
        (scope.tenant_id, source_ref_id),
    ).fetchone()
    return None if row is None else row["status"]


def latest(conn: sqlite3.Connection, scope: TenantScope, source_ref_id: str) -> Current | None:
    """The most recently read observation of the artifact, if any."""
    row = conn.execute(
        "SELECT o.obs_id, o.version_id, o.facts_json, o.observed_at, o.fetched_at,"
        " v.title, v.location FROM observations o"
        " JOIN artifact_versions v ON v.version_id = o.version_id"
        " WHERE o.tenant_id = ? AND v.tenant_id = ? AND o.source_ref_id = ?"
        " AND o.provenance = 'source_fact'"
        " ORDER BY o.fetch_seq DESC LIMIT 1",
        (scope.tenant_id, scope.tenant_id, source_ref_id),
    ).fetchone()
    if row is None:
        return None
    return Current(
        source_ref_id=source_ref_id,
        version_id=row["version_id"],
        obs_id=row["obs_id"],
        title=row["title"],
        location=row["location"],
        facts=json.loads(row["facts_json"]),
        observed_at=row["observed_at"],
        fetched_at=row["fetched_at"],
    )


def version_count(conn: sqlite3.Connection, scope: TenantScope, source_ref_id: str) -> int:
    row = conn.execute(
        "SELECT COUNT(*) AS n FROM artifact_versions WHERE tenant_id = ? AND source_ref_id = ?",
        (scope.tenant_id, source_ref_id),
    ).fetchone()
    return int(row["n"])


# --- relationships -----------------------------------------------------------------


def relate(
    conn: sqlite3.Connection,
    scope: TenantScope,
    *,
    from_ref: str,
    to_ref: str,
    type: str,
    verification: str,
    evidence: Iterable[str] = (),
) -> Relationship:
    """Record a relationship once; a later call may change its verification.

    A change to ``conflicting`` is journaled as ``relationship_conflict_detected``.
    Evidence accumulates: an observation once cited stays cited.
    """
    _require(scope)
    if type not in RELATIONSHIP_TYPES:
        raise ValueError(f"unknown relationship type: {type}")
    if verification not in VERIFICATIONS:
        raise ValueError(f"unknown verification: {verification}")
    if from_ref == to_ref:
        raise ValueError("an artifact cannot relate to itself")
    with transaction(conn):
        known = conn.execute(
            "SELECT COUNT(*) AS n FROM source_refs WHERE tenant_id = ? AND source_ref_id IN (?, ?)",
            (scope.tenant_id, from_ref, to_ref),
        ).fetchone()["n"]
        if known != 2:
            raise ValueError("both ends must be this tenant's artifacts")
        conn.execute(
            "INSERT INTO relationships (rel_id, tenant_id, from_ref, to_ref, type, verification,"
            " observer, created_at) VALUES (?, ?, ?, ?, ?, ?, 'resolver', ?)"
            " ON CONFLICT (tenant_id, from_ref, to_ref, type) DO NOTHING",
            (
                f"rl_{uuid.uuid4().hex}",
                scope.tenant_id,
                from_ref,
                to_ref,
                type,
                verification,
                utc_now(),
            ),
        )
        row = conn.execute(
            "SELECT rel_id, verification FROM relationships WHERE tenant_id = ? AND from_ref = ?"
            " AND to_ref = ? AND type = ?",
            (scope.tenant_id, from_ref, to_ref, type),
        ).fetchone()
        rel_id = row["rel_id"]
        if row["verification"] != verification:
            conn.execute(
                "UPDATE relationships SET verification = ? WHERE rel_id = ?",
                (verification, rel_id),
            )
        for obs_id in evidence:
            # Only this tenant's observations can be cited.
            conn.execute(
                "INSERT INTO relationship_evidence (rel_id, obs_id, tenant_id)"
                " SELECT ?, obs_id, tenant_id FROM observations WHERE tenant_id = ? AND obs_id = ?"
                " ON CONFLICT DO NOTHING",
                (rel_id, scope.tenant_id, obs_id),
            )
        subject = f"relationship:{rel_id}"
        summary = {"type": type, "verification": verification}
        journal.append_event(
            conn, scope, event_type="relationship_recorded", subject_ref=subject,
            basis=f"{type}:{verification}", summary=summary,
        )  # fmt: skip
        if verification == "conflicting":
            journal.append_event(
                conn, scope, event_type="relationship_conflict_detected", subject_ref=subject,
                basis=f"{type}:conflicting", summary=summary,
            )  # fmt: skip
    return _relationships(conn, scope, "r.rel_id = ?", [rel_id])[0]


def _relationships(
    conn: sqlite3.Connection, scope: TenantScope, where: str, params: Sequence[object]
) -> list[Relationship]:
    rows = conn.execute(
        "SELECT r.rel_id, r.from_ref, r.to_ref, r.type, r.verification,"  # noqa: S608
        " group_concat(e.obs_id) AS evidence FROM relationships r"
        " LEFT JOIN relationship_evidence e ON e.rel_id = r.rel_id AND e.tenant_id = r.tenant_id"
        f" WHERE r.tenant_id = ? AND {where} GROUP BY r.rel_id ORDER BY r.created_at, r.rowid",
        [scope.tenant_id, *params],
    ).fetchall()
    return [
        Relationship(
            row["rel_id"],
            row["from_ref"],
            row["to_ref"],
            row["type"],
            row["verification"],
            tuple(sorted((row["evidence"] or "").split(","))) if row["evidence"] else (),
        )
        for row in rows
    ]


def relationships_among(
    conn: sqlite3.Connection, scope: TenantScope, refs: Iterable[str]
) -> list[Relationship]:
    """Relationships whose both ends are in ``refs``."""
    wanted = sorted(set(refs))
    if not wanted:
        return []
    marks = ",".join("?" * len(wanted))
    return _relationships(
        conn, scope, f"r.from_ref IN ({marks}) AND r.to_ref IN ({marks})", [*wanted, *wanted]
    )


# --- trail resolutions --------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Resolution:
    """What the last live resolution of a work's trail left open."""

    resolved_at: str
    complete: bool
    missing: list[dict[str, object]]
    outside: list[dict[str, object]]


def record_resolution(
    conn: sqlite3.Connection,
    scope: TenantScope,
    *,
    work_id: str,
    complete: bool,
    missing: Sequence[Mapping[str, object]],
    outside: Sequence[Mapping[str, object]],
    now: str | None = None,
) -> None:
    _require(scope)
    with transaction(conn):
        conn.execute(
            "INSERT INTO trail_resolutions (work_id, tenant_id, resolved_at, complete,"
            " missing_json, outside_json) SELECT work_id, tenant_id, ?, ?, ?, ?"
            " FROM work_items WHERE tenant_id = ? AND work_id = ?"
            " ON CONFLICT (work_id) DO UPDATE SET resolved_at = excluded.resolved_at,"
            " complete = excluded.complete, missing_json = excluded.missing_json,"
            " outside_json = excluded.outside_json"
            " WHERE trail_resolutions.tenant_id = excluded.tenant_id",
            (
                now or utc_now(),
                int(complete),
                _json([dict(m) for m in missing]),
                _json([dict(o) for o in outside]),
                scope.tenant_id,
                work_id,
            ),
        )


def last_resolution(
    conn: sqlite3.Connection, scope: TenantScope, work_id: str
) -> Resolution | None:
    row = conn.execute(
        "SELECT resolved_at, complete, missing_json, outside_json FROM trail_resolutions"
        " WHERE tenant_id = ? AND work_id = ?",
        (scope.tenant_id, work_id),
    ).fetchone()
    if row is None:
        return None
    return Resolution(
        row["resolved_at"],
        bool(row["complete"]),
        json.loads(row["missing_json"]),
        json.loads(row["outside_json"]),
    )


# --- work attachments ----------------------------------------------------------------


def attach(
    conn: sqlite3.Connection, scope: TenantScope, *, work_id: str, source_ref_id: str, obs_id: str
) -> bool:
    """Attach a verified artifact to a work item, citing the observation that shows it."""
    _require(scope)
    cur = conn.execute(
        "INSERT INTO work_sources (tenant_id, work_id, source_ref_id, attached_by,"
        " evidence_obs_id) SELECT ?, w.work_id, s.source_ref_id, 'resolver', ?"
        " FROM work_items w, source_refs s WHERE w.tenant_id = ? AND w.work_id = ?"
        " AND s.tenant_id = ? AND s.source_ref_id = ?"
        " ON CONFLICT (work_id, source_ref_id) DO NOTHING",
        (scope.tenant_id, obs_id, scope.tenant_id, work_id, scope.tenant_id, source_ref_id),
    )
    return cur.rowcount == 1


def works_for_source(conn: sqlite3.Connection, scope: TenantScope, source_ref_id: str) -> list[str]:
    return [
        row["work_id"]
        for row in conn.execute(
            "SELECT work_id FROM work_sources WHERE tenant_id = ? AND source_ref_id = ?"
            " ORDER BY work_id",
            (scope.tenant_id, source_ref_id),
        )
    ]


def source_refs_by_native_id(
    conn: sqlite3.Connection, scope: TenantScope, provider: str, native_id: str
) -> list[str]:
    return [
        row["source_ref_id"]
        for row in conn.execute(
            "SELECT source_ref_id FROM source_refs WHERE tenant_id = ? AND provider = ?"
            " AND native_id = ? ORDER BY first_seen_at",
            (scope.tenant_id, provider, native_id),
        )
    ]


def works_by_title(
    conn: sqlite3.Connection, scope: TenantScope, text: str, limit: int
) -> list[tuple[str, str]]:
    """Work items whose title contains ``text`` (case-insensitive): ``(work_id, title)``."""
    needle = text.casefold()
    found: list[tuple[str, str]] = []
    for row in conn.execute(
        "SELECT work_id, title FROM work_items WHERE tenant_id = ? ORDER BY created_at, work_id",
        (scope.tenant_id,),
    ):
        if needle in row["title"].casefold():
            found.append((row["work_id"], row["title"]))
            if len(found) >= limit:
                break
    return found


# --- routing misses ------------------------------------------------------------------


def query_hash(tenant_id: str, query: str) -> str:
    """A per-tenant SHA-256 of the query, so misses can be counted, not read."""
    return hashlib.sha256(_json([tenant_id, query]).encode()).hexdigest()


def record_miss(
    conn: sqlite3.Connection,
    scope: TenantScope,
    *,
    reason: str,
    query: str,
    matched_patterns: Sequence[str],
    actors_tried: Sequence[str],
    result_counts: Mapping[str, int],
) -> str:
    _require(scope)
    if reason not in MISS_REASONS:
        raise ValueError(f"unknown miss reason: {reason}")
    miss_id = f"rm_{uuid.uuid4().hex}"
    with transaction(conn):
        conn.execute(
            "INSERT INTO routing_misses (miss_id, tenant_id, at, reason, query_hash,"
            " query_length, matched_patterns, actors_tried, result_counts)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                miss_id,
                scope.tenant_id,
                utc_now(),
                reason,
                query_hash(scope.tenant_id, query),
                len(query),
                _json(sorted(set(matched_patterns))),
                _json(sorted(set(actors_tried))),
                _json(dict(sorted(result_counts.items()))),
            ),
        )
    return miss_id
