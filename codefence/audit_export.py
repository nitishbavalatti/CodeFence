"""Streaming audit export (JSONL / JSON / CSV), written atomically when going to a file."""

from __future__ import annotations

import csv
import json
import os
from datetime import datetime, timezone
from typing import IO, Any, Iterable

from codefence.exitcodes import JSON_SCHEMA_VERSION


class ExportError(Exception):
    pass


def parse_when(value: str | None, flag: str) -> datetime | None:
    if value is None:
        return None
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        raise ExportError(f"{flag}: {value!r} is not an ISO date/time (e.g. 2026-11-01 or 2026-11-01T12:00:00+00:00)") from None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _csv_cell(value: str) -> str:
    """Neutralise spreadsheet formula injection: a cell starting with = + - @ (or tab/CR) is treated as
    a formula by Excel/Sheets. Event details contain attacker-influenced text (file paths, task text)."""
    return "'" + value if value[:1] in ("=", "+", "-", "@", "\t", "\r") else value


def _write(events: Iterable[dict[str, Any]], fmt: str, out: IO[str]) -> int:
    n = 0
    if fmt == "jsonl":
        for e in events:
            out.write(json.dumps({"schema_version": JSON_SCHEMA_VERSION, **e}, default=str, sort_keys=True) + "\n")
            n += 1
    elif fmt == "json":
        out.write('{"schema_version": %s, "events": [' % json.dumps(JSON_SCHEMA_VERSION))
        for e in events:
            out.write(("," if n else "") + "\n  " + json.dumps(e, default=str, sort_keys=True))
            n += 1
        out.write("\n]}\n")
    elif fmt == "csv":
        w = csv.writer(out, lineterminator="\n")
        w.writerow(["id", "timestamp", "event_type", "detail_json"])
        for e in events:
            w.writerow([e["id"], e["timestamp"], _csv_cell(e["event_type"]),
                        _csv_cell(json.dumps(e["detail"], default=str, sort_keys=True))])
            n += 1
    else:
        raise ExportError(f"unknown format {fmt!r}")
    return n


def export_events(events: Iterable[dict[str, Any]], fmt: str, output_path: str | None = None, stream: IO[str] | None = None) -> int:
    if output_path is None:
        return _write(events, fmt, stream)           # type: ignore[arg-type]
    directory = os.path.dirname(os.path.abspath(output_path))
    os.makedirs(directory, exist_ok=True)
    tmp = output_path + ".tmp"
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)      # exports can hold paths/task text: owner-only
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            n = _write(events, fmt, fh)
        os.replace(tmp, output_path)
        return n
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise
