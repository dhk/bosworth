"""Actors and work packs (design §12, decisions D16 and D17).

An *actor* is one source Bosworth can read: a reviewed manifest (``manifests/actors``)
plus a read-only adapter module (``bosworth.adapters.<actor_id>``). A *work pack*
(``manifests/packs``) names a kind of work and which actors it needs. The core reads
manifests and never names a provider, so adding an actor is one manifest and one
adapter, with no core change (AT-D13).
"""
