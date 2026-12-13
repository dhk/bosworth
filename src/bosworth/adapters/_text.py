"""Identifiers and links found in source text, shared by the adapters."""

from __future__ import annotations

import re

_UUID = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_LINK = re.compile(r"https?://[^\s<>\"'`)\]]+", re.IGNORECASE)
_LINK_TRAIL = ".,;:!?"


def identifiers_in(*texts: str) -> tuple[str, ...]:
    found: dict[str, None] = {}
    for text in texts:
        for match in _UUID.finditer(text or ""):
            found[match.group(0).lower()] = None
    return tuple(found)


def links_in(*texts: str) -> tuple[str, ...]:
    """Raw links found in text, in order, without duplicates. Never fetched here."""
    found: dict[str, None] = {}
    for text in texts:
        for match in _LINK.finditer(text or ""):
            found[match.group(0).rstrip(_LINK_TRAIL)] = None
    return tuple(found)
