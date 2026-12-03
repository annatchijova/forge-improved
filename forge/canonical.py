"""Single, typed, deterministic serializer for sealed FORGE data."""
from __future__ import annotations

import json
from dataclasses import asdict, is_dataclass
from typing import Any

CANONICALIZE_VERSION = "1"


def _typed(value: Any) -> Any:
    if value is None:
        return {"type": "null"}
    if isinstance(value, bool):
        return {"type": "bool", "value": value}
    if isinstance(value, int):
        return {"type": "int", "value": str(value)}
    if isinstance(value, float):
        raise TypeError("floats are not allowed in sealed payloads")
    if isinstance(value, str):
        return {"type": "str", "value": value}
    if is_dataclass(value):
        return _typed(asdict(value))
    if isinstance(value, dict):
        # Coercing keys with str() made {1: a, "1": b} and {"1": b} encode
        # identically, silently dropping a; a seal over it did not cover it.
        # Sealed payloads come from JSON, whose keys are strings, so other
        # key types are refused like floats rather than coerced.
        if any(not isinstance(key, str) for key in value):
            raise TypeError("non-string keys are not allowed in sealed payloads")
        return {"type": "dict", "value": {key: _typed(value[key]) for key in sorted(value)}}
    if isinstance(value, (list, tuple)):
        return {"type": "list", "value": [_typed(item) for item in value]}
    raise TypeError(f"unsupported sealed value: {type(value).__name__}")


def canonical_json(value: Any) -> str:
    return json.dumps(_typed(value), ensure_ascii=False, sort_keys=True, separators=(",", ":"))
