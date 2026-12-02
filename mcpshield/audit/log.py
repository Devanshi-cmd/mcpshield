"""Tamper-evident audit log: one SQLite row per decision, hash-chained.

Each record stores the hash of the previous one, and its own hash covers
every field plus that previous hash. Editing a record changes its hash (so
the next record's ``prev_hash`` no longer matches), and deleting one breaks
the link between its neighbours. ``mcpshield audit verify`` recomputes the
chain and reports the first bad record.

Appends from several processes (a gateway, ``mcpshield demo``'s gateway, the
dashboard) are serialised with ``BEGIN IMMEDIATE``, so the chain stays
linear. Secrets are redacted *before* anything is written.

Limit (see THREAT_MODEL.md): someone who can rewrite the whole database
can recompute every hash. Truncating the newest records is not visible in
the chain itself either. ``audit verify`` prints the head hash so it can be
anchored somewhere the gateway's host can't write (and checked later with
``--expect-head``).
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import sqlite3
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mcpshield.detect import dlp
from mcpshield.redact import scrub_keys

GENESIS = "0" * 64
FIELDS = (
    "ts",
    "kind",
    "identity",
    "transport",
    "conversation",
    "method",
    "upstream",
    "target",
    "request_id",
    "outcome",
    "action",
    "rule_id",
    "error_code",
    "reason",
    "findings",
    "latency_ms",
    "arguments",
    "result",
)

# Built from constants only (no user input), so string formatting is safe here.
_INSERT_SQL = (
    f"INSERT INTO audit ({', '.join(FIELDS)}, prev_hash, hash) "  # noqa: S608
    f"VALUES ({', '.join('?' for _ in FIELDS)}, ?, ?)"
)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit (
    seq          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts           REAL NOT NULL,
    kind         TEXT NOT NULL,       -- request | tool_review | approval | system
    identity     TEXT,
    transport    TEXT,
    conversation TEXT,
    method       TEXT,
    upstream     TEXT,
    target       TEXT,
    request_id   TEXT,
    outcome      TEXT NOT NULL,       -- allowed | blocked | error | quarantined | redacted ...
    action       TEXT,                -- policy action that applied
    rule_id      TEXT,
    error_code   INTEGER,
    reason       TEXT,
    findings     TEXT,                -- JSON list (evidence already masked)
    latency_ms   REAL,
    arguments    TEXT,                -- JSON, redacted; only with payloads: full
    result       TEXT,                -- JSON, redacted; only with payloads: full
    prev_hash    TEXT NOT NULL,
    hash         TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_ts ON audit(ts);
"""


def record_hash(prev_hash: str, record: dict[str, Any]) -> str:
    canon = json.dumps(
        [prev_hash, [record.get(f) for f in FIELDS]], separators=(",", ":"), ensure_ascii=False
    )
    return hashlib.sha256(canon.encode()).hexdigest()


def redact_payload(value: Any, limit: int = 16_384) -> str | None:
    """JSON for storage: secrets masked (by key name and by DLP), size-capped."""
    if value is None:
        return None
    clean = dlp.redact_json(scrub_keys(value))
    text = json.dumps(clean, ensure_ascii=False)
    if len(text) > limit:
        text = json.dumps({"truncated": True, "preview": text[: limit // 2]})
    return text


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    count: int
    head: str
    first_bad_seq: int | None = None
    problem: str | None = None


class AuditLog:
    def __init__(self, path: Path, *, payloads: str = "metadata") -> None:
        self.path = path
        self.payloads = payloads
        path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(
            str(path), timeout=15, check_same_thread=False, isolation_level=None
        )
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA busy_timeout=15000")
            # WAL + NORMAL: a commit survives an application crash without an
            # fsync per record; only an OS crash / power loss can drop the last
            # few records (and the hash chain still verifies). See THREAT_MODEL.md.
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.executescript(_SCHEMA)

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ------------------------------------------------------------------ write

    def append(self, **fields: Any) -> int:
        """Add one record; returns its sequence number."""
        rec: dict[str, Any] = {f: None for f in FIELDS}
        rec.update({k: v for k, v in fields.items() if k in FIELDS})
        rec["ts"] = float(rec["ts"] or time.time())
        if rec["kind"] is None:
            rec["kind"] = "request"
        if rec["outcome"] is None:
            rec["outcome"] = "allowed"
        if isinstance(rec["findings"], list | tuple):
            rec["findings"] = (
                json.dumps(list(rec["findings"]), ensure_ascii=False) if rec["findings"] else None
            )
        if self.payloads != "full":
            rec["arguments"] = rec["result"] = None
        else:
            rec["arguments"] = redact_payload(rec["arguments"])
            rec["result"] = redact_payload(rec["result"])
        if rec["request_id"] is not None:
            rec["request_id"] = str(rec["request_id"])
        if rec["latency_ms"] is not None:
            rec["latency_ms"] = round(float(rec["latency_ms"]), 3)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")  # serialise appenders across processes
            try:
                row = self._conn.execute(
                    "SELECT hash FROM audit ORDER BY seq DESC LIMIT 1"
                ).fetchone()
                prev = row["hash"] if row else GENESIS
                h = record_hash(prev, rec)
                cur = self._conn.execute(
                    _INSERT_SQL,
                    (*[rec[f] for f in FIELDS], prev, h),
                )
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
        return int(cur.lastrowid or 0)

    # ------------------------------------------------------------------ read

    def rows(
        self, *, after: int = 0, limit: int | None = None, newest_first: bool = False
    ) -> list[dict[str, Any]]:
        sql = (
            "SELECT * FROM audit WHERE seq > ? ORDER BY seq DESC"
            if newest_first
            else "SELECT * FROM audit WHERE seq > ? ORDER BY seq ASC"
        )
        args: tuple[Any, ...] = (after,)
        if limit is not None:
            sql += " LIMIT ?"
            args += (limit,)
        with self._lock:
            return [_row(r) for r in self._conn.execute(sql, args).fetchall()]

    def iter_all(self) -> Iterator[dict[str, Any]]:
        with self._lock:
            cur = self._conn.execute("SELECT * FROM audit ORDER BY seq ASC")
            rows = cur.fetchall()
        for r in rows:
            yield _row(r)

    def query(self, sql: str, args: tuple[Any, ...] = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(sql, args).fetchall()

    def verify(self) -> VerifyResult:
        prev = GENESIS
        count = 0
        last_seq = 0
        with self._lock:
            rows = self._conn.execute("SELECT * FROM audit ORDER BY seq ASC").fetchall()
        for r in rows:
            count += 1
            rec = {f: r[f] for f in FIELDS}
            if r["prev_hash"] != prev:
                problem = (
                    "record(s) deleted before this one"
                    if r["seq"] != last_seq + 1
                    else "previous record was modified (chain link broken)"
                )
                return VerifyResult(False, count, prev, r["seq"], problem)
            if record_hash(prev, rec) != r["hash"]:
                return VerifyResult(
                    False, count, prev, r["seq"], "record was modified (hash mismatch)"
                )
            prev = r["hash"]
            last_seq = r["seq"]
        return VerifyResult(True, count, prev)


def _row(r: sqlite3.Row) -> dict[str, Any]:
    d = dict(r)
    for key in ("findings", "arguments", "result"):
        if d.get(key):
            with contextlib.suppress(ValueError):
                d[key] = json.loads(d[key])
    return d
