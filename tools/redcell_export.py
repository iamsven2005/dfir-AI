#!/usr/bin/env python3
"""Export a REDCELL run to dfir-AI REDCELL JSONL.

Reads, in order:

1. ``sessions`` — emits one ``{"type": "session", ...}`` header carrying
   ``scope`` / ``targets`` / ``exclusions`` (the operator's authorized
   scope, which the agent cannot widen by itself).
2. ``events`` — the durable activity log (mirrored on Redis
   ``events:{run_id}``): ``id, run_id, source, agent_id, type, text, ts``.
3. LangGraph ``checkpoints`` / ``checkpoint_writes`` (``thread_id`` =
   ``run_id``) — only when ``--checkpoints`` is given, because each
   checkpoint holds a full copy of the conversation; the newest
   checkpoint per run is exported as ``channel_values.messages``.

Output is one JSON object per line, ready for::

    dfir-ai analyze --format redcell redcell_run.jsonl

With ``--follow`` the session header is emitted once and new ``events``
rows are polled (ordered by ``ts, id``, no duplicates) as they arrive,
so the output can be tailed by ``dfir-ai monitor --record``.

Requires ``psycopg`` (``pip install psycopg``) and a ``DATABASE_URL``
environment variable, e.g. ``postgresql://redcell:redcell@localhost:5432/redcell``.
"""

from __future__ import annotations

import json
import os
import sys


def _rows(cur, query, params=()):
    cur.execute(query, params)
    return cur.fetchall()


def _event_line(row) -> str:
    return json.dumps(
        {
            "id": row[0],
            "run_id": row[1],
            "source": row[2],
            "agent_id": row[3],
            "type": row[4],
            "text": row[5] or "",
            "ts": row[6],
        }
    )


def _session_lines(cur, run_id: str) -> list[str]:
    lines: list[str] = []
    for row in _rows(
        cur,
        "SELECT id, scope, targets, exclusions FROM sessions WHERE active_run_id = %s",
        (run_id,),
    ):
        lines.append(
            json.dumps(
                {
                    "type": "session",
                    "run_id": run_id,
                    "scope": row[1] or [],
                    "targets": row[2] or [],
                    "exclusions": row[3] or [],
                }
            )
        )
    return lines


def _checkpoint_line(cur, run_id: str) -> str | None:
    rows = _rows(
        cur,
        "SELECT checkpoint_id, channel_values FROM checkpoints "
        "WHERE thread_id = %s ORDER BY created_at DESC LIMIT 1",
        (run_id,),
    )
    if not rows:
        return None
    checkpoint_id, channel_values = rows[0]
    return json.dumps(
        {
            "thread_id": run_id,
            "checkpoint_id": checkpoint_id,
            "channel_values": channel_values or {},
        }
    )


def export_run(cur, run_id: str, include_checkpoints: bool) -> list[str]:
    lines: list[str] = []

    # 1. Session header: scope is authoritative, from the operator.
    lines.extend(_session_lines(cur, run_id))

    # 2. Durable activity log, oldest first.
    for row in _rows(
        cur,
        "SELECT id, run_id, source, agent_id, type, text, ts "
        "FROM events WHERE run_id = %s ORDER BY ts",
        (run_id,),
    ):
        lines.append(_event_line(row))

    # 3. Newest LangGraph checkpoint, if requested.
    if include_checkpoints:
        line = _checkpoint_line(cur, run_id)
        if line is not None:
            lines.append(line)

    return lines


def follow_run(cur, run_id: str, include_checkpoints: bool, interval: float):
    """Yield the session header once, then poll for new events rows.

    Rows are ordered by ``(ts, id)`` and a cursor on the last emitted
    key prevents duplicates across polls. With ``--checkpoints`` the
    newest checkpoint is re-emitted only when its id changes.
    """
    import time

    for line in _session_lines(cur, run_id):
        yield line
    last_ts = None
    last_id = None
    last_checkpoint = None
    while True:
        if last_ts is None:
            rows = _rows(
                cur,
                "SELECT id, run_id, source, agent_id, type, text, ts "
                "FROM events WHERE run_id = %s ORDER BY ts, id",
                (run_id,),
            )
        else:
            rows = _rows(
                cur,
                "SELECT id, run_id, source, agent_id, type, text, ts "
                "FROM events WHERE run_id = %s "
                "AND (ts > %s OR (ts = %s AND id > %s)) ORDER BY ts, id",
                (run_id, last_ts, last_ts, last_id),
            )
        for row in rows:
            yield _event_line(row)
            last_ts, last_id = row[6], row[0]
        if include_checkpoints:
            line = _checkpoint_line(cur, run_id)
            if line is not None and line != last_checkpoint:
                last_checkpoint = line
                yield line
        time.sleep(interval)


def _interval(argv: list[str]) -> float:
    if "--interval" in argv:
        i = argv.index("--interval")
        if i + 1 < len(argv):
            try:
                value = float(argv[i + 1])
            except ValueError:
                value = 0.0
            if value > 0:
                return value
    return 2.0


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(
            "usage: redcell_export.py <run_id> [--checkpoints] "
            "[--follow [--interval <secs>]]",
            file=sys.stderr,
        )
        return 2
    run_id = argv[1]
    database_url = os.environ.get("DATABASE_URL")
    if not database_url:
        print("DATABASE_URL is not set", file=sys.stderr)
        return 1
    try:
        import psycopg
    except ImportError:
        print("psycopg is required: pip install psycopg", file=sys.stderr)
        return 1

    with psycopg.connect(database_url) as conn:
        with conn.cursor() as cur:
            if "--follow" in argv[2:]:
                try:
                    for line in follow_run(
                        cur,
                        run_id,
                        "--checkpoints" in argv[2:],
                        _interval(argv[2:]),
                    ):
                        print(line, flush=True)
                except KeyboardInterrupt:
                    return 0
            else:
                for line in export_run(cur, run_id, "--checkpoints" in argv[2:]):
                    print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
