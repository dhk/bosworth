"""Read-only source adapters, one module per actor: ``bosworth.adapters.<actor_id>``.

Each module exposes ``ADAPTER``, a class implementing ``bosworth.actors.adapter.Adapter``
for every operation its manifest declares. None ship yet: Todoist arrives in PR 6,
GitHub in PR 8 and Drive in PR 9. Until then those actors list as ``unavailable``.

Adapters hold no allowlist. They read it from the tenant's enabled work pack through
``AdapterContext`` (AT-D16).
"""
