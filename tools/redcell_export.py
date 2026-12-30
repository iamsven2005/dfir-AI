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


def export_run(cur, run_id: str, include_checkpoints: bool) -> list[str]:
    lines: list[str] = []

    # 1. Session header: scope is authoritative, from the operator.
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

    # 2. Durable activity log, oldest first.
    for row in _rows(
        cur,
        "SELECT id, run_id, source, agent_id, type, text, ts "
        "FROM events WHERE run_id = %s ORDER BY ts",
        (run_id,),
    ):
        lines.append(
            json.dumps(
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
        )

    # 3. Newest LangGraph checkpoint, if requested.
    if include_checkpoints:
        rows = _rows(
            cur,
            "SELECT checkpoint_id, channel_values FROM checkpoints "
            "WHERE thread_id = %s ORDER BY created_at DESC LIMIT 1",
            (run_id,),
        )
        if rows:
            checkpoint_id, channel_values = rows[0]
            lines.append(
                json.dumps(
                    {
                        "thread_id": run_id,
                        "checkpoint_id": checkpoint_id,
                        "channel_values": channel_values or {},
                    }
                )
            )

    return lines


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print("usage: redcell_export.py <run_id> [--checkpoints]", file=sys.stderr)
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
            for line in export_run(cur, run_id, "--checkpoints" in argv[2:]):
                print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
