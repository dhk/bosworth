"""Read-only source adapters, one module per actor: ``bosworth.adapters.<actor_id>``.

Each module exposes ``ADAPTER``, an object implementing ``bosworth.actors.contract.Adapter``
for every operation its manifest declares: Todoist (PR 6), GitHub (PR 8) and Google
Drive (PR 9).

Adapters hold no allowlist. They read it from the tenant's enabled work pack through
``AdapterContext`` (AT-D16).
"""
