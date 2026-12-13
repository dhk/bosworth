"""Read-only source adapters, one module per actor: ``bosworth.adapters.<actor_id>``.

Each module exposes ``ADAPTER``, an object implementing ``bosworth.actors.contract.Adapter``
for every operation its manifest declares. Todoist ships (PR 6); GitHub arrives in PR 8
and Drive in PR 9, and until then those actors list as ``unavailable``.

Adapters hold no allowlist. They read it from the tenant's enabled work pack through
``AdapterContext`` (AT-D16).
"""
