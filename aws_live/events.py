"""
Simple event ingestion pipeline for replaying JSON change events.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Iterable
from pathlib import Path

from aws_live.evidence import write
from aws_live.state import ResourceRow, StateStore


def ingest(state: StateStore, source: str | Path | None = None) -> set[str]:
    """
    Read events from a JSON file or stdin (when source is None or "-") and apply them to the state store.
    """
    events = list(_load_events(source))
    changed: set[str] = set()
    for index, event in enumerate(events):
        resource_id = event.get("resource_id")
        resource_type = event.get("resource_type")
        properties = event.get("properties", {})
        account_id = event.get("account_id")
        region = event.get("region")
        tags = event.get("tags", {})
        if not resource_id or not resource_type:
            continue
        row = ResourceRow(
            arn=resource_id,
            type=resource_type,
            account_id=account_id,
            region=region,
            props=properties,
            tags=tags if isinstance(tags, dict) else {},
        )
        updated = state.upsert_resources([row])
        if updated:
            changed.update(updated)
        write(f"event.ingest.{resource_id}-{index}", event)
    return changed


def _load_events(source: str | Path | None) -> Iterable[dict]:
    """
    Load events from the given source. Accepts JSON array, single JSON object, or newline-delimited JSON.
    """
    if source in (None, "-"):
        payload = sys.stdin.read()
    else:
        payload = Path(source).read_text()

    payload = payload.strip()
    if not payload:
        return []

    try:
        data = json.loads(payload)
    except json.JSONDecodeError:
        events: list[dict] = []
        for line in payload.splitlines():
            line = line.strip()
            if not line:
                continue
            events.append(json.loads(line))
        return events

    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        return [data]
    return []
