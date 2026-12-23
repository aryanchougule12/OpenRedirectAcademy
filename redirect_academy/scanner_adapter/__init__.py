"""Scanner-agnostic findings import + evaluation adapter for Open Redirect Academy.

Public API::

    from redirect_academy.scanner_adapter import build_interchange, run_scorecard

``build_interchange`` turns a generic scanner-findings document into the exact
interchange format consumed by :mod:`redirect_academy.evaluator`. ``run_scorecard``
drives the whole pipeline (scanner JSON -> adapter -> evaluator -> scorecard).

The adapter is deliberately not tied to any specific scanner product. See
``INTEGRATION.md`` for the input schema and a proposed CLI wiring.
"""

from __future__ import annotations

from .adapter import build_interchange, run_scorecard
from .mapping import MappingResult, map_finding, resolve_origin
from .schema import classify_confidence, validate_document

__all__ = [
    "build_interchange",
    "run_scorecard",
    "map_finding",
    "resolve_origin",
    "MappingResult",
    "classify_confidence",
    "validate_document",
]
