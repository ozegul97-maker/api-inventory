"""A snapshot is the inventory frozen at one moment. Field NAMES and TYPES only."""
from __future__ import annotations

import json
from dataclasses import asdict, fields
from datetime import datetime, timezone
from pathlib import Path

from inventory.models import Endpoint

FORMAT = "api-inventory-snapshot"
VERSION = 1


class SnapshotError(Exception):
    """The snapshot file is missing or not a snapshot."""


def make_snapshot(endpoints, label: str = "", taken_at: str | None = None) -> dict:
    return {
        "format": FORMAT, "version": VERSION, "label": label,
        "taken_at": taken_at or datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "endpoints": [asdict(e) for e in endpoints],
    }


def save_snapshot(path, snapshot: dict) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(snapshot, indent=2), encoding="utf-8")


def load_snapshot(path) -> dict:
    try:
        snap = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except FileNotFoundError:
        raise SnapshotError(f"Snapshot not found: {path}")
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        raise SnapshotError(f"Not a valid snapshot file: {e}")
    if not isinstance(snap, dict) or snap.get("format") != FORMAT or not isinstance(snap.get("endpoints"), list):
        raise SnapshotError("Not an api-inventory snapshot (create one with: python -m drift.cli snapshot ...)")
    return snap


def endpoints_from_snapshot(snapshot: dict) -> list:
    known = {f.name for f in fields(Endpoint)}
    return [Endpoint(**{k: v for k, v in d.items() if k in known}) for d in snapshot["endpoints"]]
