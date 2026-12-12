"""SQLite store: migrations, tenant-scoped data access and the journal (design §8, §9).

Every function that reads or writes tenant data takes a ``TenantScope``
(``bosworth.policy``), never a bare tenant ID, and filters on ``scope.tenant_id``.
"""
