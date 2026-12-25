"""Gateway state in SQLite (WAL): approval requests, and tool pins (M5).

SQLite rather than memory because the CLI (``mcpshield approvals approve``)
and the dashboard are separate from the gateway process that is waiting, and
because pins must survive restarts. WAL lets readers and the single writer
proceed concurrently; ``busy_timeout`` covers the brief write locks.
"""

from __future__ import annotations

import json
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

ApprovalStatus = Literal["pending", "approved", "denied", "expired", "cancelled"]

_SCHEMA = """
CREATE TABLE IF NOT EXISTS approvals (
    id          TEXT PRIMARY KEY,
    created     REAL NOT NULL,
    expires     REAL NOT NULL,
    identity    TEXT NOT NULL,
    method      TEXT NOT NULL,
    upstream    TEXT NOT NULL,
    target      TEXT NOT NULL,
    rule_id     TEXT,
    reason      TEXT NOT NULL,
    arguments   TEXT NOT NULL,      -- JSON, secrets already redacted
    kind        TEXT NOT NULL DEFAULT 'call',
    detail      TEXT,               -- JSON, e.g. a tool-definition diff
    status      TEXT NOT NULL DEFAULT 'pending',
    decided_by  TEXT,
    decided_at  REAL,
    note        TEXT
);
CREATE INDEX IF NOT EXISTS approvals_status ON approvals(status, created);

CREATE TABLE IF NOT EXISTS upstream_health (
    identity    TEXT NOT NULL,
    upstream    TEXT NOT NULL,
    snapshot    TEXT NOT NULL,      -- JSON
    updated     REAL NOT NULL,
    PRIMARY KEY (identity, upstream)
);

CREATE TABLE IF NOT EXISTS tool_pins (
    upstream    TEXT NOT NULL,
    kind        TEXT NOT NULL,      -- tools | prompts
    name        TEXT NOT NULL,
    sha256      TEXT NOT NULL,      -- of the approved definition
    definition  TEXT NOT NULL,      -- JSON of the approved definition
    status      TEXT NOT NULL,      -- approved | quarantined
    pending_sha256      TEXT,       -- current definition awaiting re-approval
    pending_definition  TEXT,
    reason      TEXT,
    first_seen  REAL NOT NULL,
    updated     REAL NOT NULL,
    PRIMARY KEY (upstream, kind, name)
);
"""


@dataclass(frozen=True)
class Approval:
    id: str
    created: float
    expires: float
    identity: str
    method: str
    upstream: str
    target: str
    rule_id: str | None
    reason: str
    arguments: Any
    kind: str
    detail: Any
    status: ApprovalStatus
    decided_by: str | None
    decided_at: float | None
    note: str | None


class StateStore:
    def __init__(self, path: Path) -> None:
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(path), timeout=10, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA busy_timeout=10000")
            self._conn.executescript(_SCHEMA)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def execute(self, sql: str, args: tuple[Any, ...] = ()) -> list[sqlite3.Row]:
        with self._lock:
            cur = self._conn.execute(sql, args)
            rows = cur.fetchall()
            self._conn.commit()
            return rows

    # ------------------------------------------------------------------ health

    def write_health(self, identity: str, snapshots: list[dict[str, Any]]) -> None:
        now = time.time()
        with self._lock:
            for snap in snapshots:
                self._conn.execute(
                    "INSERT INTO upstream_health (identity, upstream, snapshot, updated) VALUES (?,?,?,?)"
                    " ON CONFLICT(identity, upstream) DO UPDATE SET snapshot = excluded.snapshot,"
                    " updated = excluded.updated",
                    (identity, snap["upstream"], json.dumps(snap), now),
                )
            self._conn.commit()

    def read_health(self, max_age_s: float = 3600) -> list[dict[str, Any]]:
        rows = self.execute(
            "SELECT identity, snapshot, updated FROM upstream_health WHERE updated > ? ORDER BY upstream, identity",
            (time.time() - max_age_s,),
        )
        return [
            {"identity": r["identity"], "updated": r["updated"], **json.loads(r["snapshot"])}
            for r in rows
        ]

    # ------------------------------------------------------------------ approvals

    def create_approval(
        self,
        *,
        identity: str,
        method: str,
        upstream: str,
        target: str,
        rule_id: str | None,
        reason: str,
        arguments: Any,
        timeout_s: float,
        kind: str = "call",
        detail: Any = None,
    ) -> str:
        aid = secrets.token_hex(4)  # short enough to type in the CLI
        now = time.time()
        self.execute(
            "INSERT INTO approvals (id, created, expires, identity, method, upstream, target,"
            " rule_id, reason, arguments, kind, detail) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                aid,
                now,
                now + timeout_s,
                identity,
                method,
                upstream,
                target,
                rule_id,
                reason,
                json.dumps(arguments, ensure_ascii=False)[:8192],
                kind,
                json.dumps(detail, ensure_ascii=False) if detail is not None else None,
            ),
        )
        return aid

    def get_approval(self, aid: str) -> Approval | None:
        rows = self.execute("SELECT * FROM approvals WHERE id = ?", (aid,))
        return _approval(rows[0]) if rows else None

    def list_approvals(
        self, status: ApprovalStatus | None = "pending", limit: int = 100
    ) -> list[Approval]:
        self.expire_approvals()
        if status is None:
            rows = self.execute("SELECT * FROM approvals ORDER BY created DESC LIMIT ?", (limit,))
        else:
            rows = self.execute(
                "SELECT * FROM approvals WHERE status = ? ORDER BY created DESC LIMIT ?",
                (status, limit),
            )
        return [_approval(r) for r in rows]

    def count_pending(self) -> int:
        rows = self.execute("SELECT COUNT(*) AS n FROM approvals WHERE status = 'pending'")
        return int(rows[0]["n"])

    def close_tool_reviews(self, target: str, method: str, why: str) -> None:
        """Cancel the open review requests for one tool or prompt: they describe a
        definition that is no longer the one waiting."""
        self.execute(
            "UPDATE approvals SET status = 'cancelled', decided_by = 'mcpshield', decided_at = ?,"
            " note = ? WHERE status = 'pending' AND kind IN ('tool_change', 'tool_review')"
            " AND target = ? AND method = ?",
            (time.time(), why, target, method),
        )

    def decide(self, aid: str, status: ApprovalStatus, *, by: str, note: str | None = None) -> bool:
        """Approve/deny/cancel a *pending*, unexpired request. False if it wasn't pending."""
        with self._lock:
            cur = self._conn.execute(
                "UPDATE approvals SET status = ?, decided_by = ?, decided_at = ?, note = ?"
                " WHERE id = ? AND status = 'pending' AND expires > ?",
                (status, by, time.time(), note, aid, time.time()),
            )
            self._conn.commit()
            return cur.rowcount == 1

    def expire_approvals(self) -> None:
        self.execute(
            "UPDATE approvals SET status = 'expired' WHERE status = 'pending' AND expires <= ?",
            (time.time(),),
        )


def _approval(r: sqlite3.Row) -> Approval:
    return Approval(
        id=r["id"],
        created=r["created"],
        expires=r["expires"],
        identity=r["identity"],
        method=r["method"],
        upstream=r["upstream"],
        target=r["target"],
        rule_id=r["rule_id"],
        reason=r["reason"],
        arguments=json.loads(r["arguments"]),
        kind=r["kind"],
        detail=json.loads(r["detail"]) if r["detail"] else None,
        status=r["status"],
        decided_by=r["decided_by"],
        decided_at=r["decided_at"],
        note=r["note"],
    )


# --------------------------------------------------------------------------- tool pins


@dataclass(frozen=True)
class Pin:
    upstream: str
    kind: str
    name: str
    sha256: str
    definition: Any
    status: Literal["approved", "quarantined"]
    pending_sha256: str | None
    pending_definition: Any
    reason: str | None
    first_seen: float
    updated: float


def _pin(r: sqlite3.Row) -> Pin:
    return Pin(
        upstream=r["upstream"],
        kind=r["kind"],
        name=r["name"],
        sha256=r["sha256"],
        definition=json.loads(r["definition"]),
        status=r["status"],
        pending_sha256=r["pending_sha256"],
        pending_definition=json.loads(r["pending_definition"]) if r["pending_definition"] else None,
        reason=r["reason"],
        first_seen=r["first_seen"],
        updated=r["updated"],
    )


class PinStore:
    """Pinned (approved) tool definitions, global per (upstream, kind, name)."""

    def __init__(self, store: StateStore) -> None:
        self.store = store

    def get(self, upstream: str, kind: str, name: str) -> Pin | None:
        rows = self.store.execute(
            "SELECT * FROM tool_pins WHERE upstream = ? AND kind = ? AND name = ?",
            (upstream, kind, name),
        )
        return _pin(rows[0]) if rows else None

    def all(self) -> list[Pin]:
        return [
            _pin(r)
            for r in self.store.execute("SELECT * FROM tool_pins ORDER BY upstream, kind, name")
        ]

    def pin(
        self,
        upstream: str,
        kind: str,
        name: str,
        sha: str,
        definition: Any,
        *,
        status: Literal["approved", "quarantined"],
        reason: str | None,
    ) -> None:
        """First sighting: record the definition (approved, or quarantined pending review)."""
        now = time.time()
        approved = status == "approved"
        self.store.execute(
            "INSERT OR IGNORE INTO tool_pins (upstream, kind, name, sha256, definition, status,"
            " pending_sha256, pending_definition, reason, first_seen, updated)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (
                upstream,
                kind,
                name,
                sha if approved else "",
                json.dumps(definition) if approved else "null",
                status,
                None if approved else sha,
                None if approved else json.dumps(definition),
                reason,
                now,
                now,
            ),
        )

    def quarantine(
        self, upstream: str, kind: str, name: str, sha: str, definition: Any, reason: str
    ) -> None:
        self.store.execute(
            "UPDATE tool_pins SET status = 'quarantined', pending_sha256 = ?, pending_definition = ?,"
            " reason = ?, updated = ? WHERE upstream = ? AND kind = ? AND name = ?",
            (sha, json.dumps(definition), reason, time.time(), upstream, kind, name),
        )

    def restore(self, upstream: str, kind: str, name: str) -> None:
        """The upstream went back to the approved definition."""
        self.store.execute(
            "UPDATE tool_pins SET status = 'approved', pending_sha256 = NULL, pending_definition = NULL,"
            " reason = NULL, updated = ? WHERE upstream = ? AND kind = ? AND name = ?",
            (time.time(), upstream, kind, name),
        )

    def approve(self, upstream: str, kind: str, name: str) -> bool:
        """Accept the pending definition as the new pin."""
        with self.store._lock:
            cur = self.store._conn.execute(
                "UPDATE tool_pins SET status = 'approved', sha256 = pending_sha256,"
                " definition = pending_definition, pending_sha256 = NULL, pending_definition = NULL,"
                " reason = NULL, updated = ?"
                " WHERE upstream = ? AND kind = ? AND name = ? AND status = 'quarantined'"
                " AND pending_sha256 IS NOT NULL",
                (time.time(), upstream, kind, name),
            )
            self.store._conn.commit()
            return cur.rowcount == 1

    def forget(self, upstream: str, kind: str, name: str) -> bool:
        with self.store._lock:
            cur = self.store._conn.execute(
                "DELETE FROM tool_pins WHERE upstream = ? AND kind = ? AND name = ?",
                (upstream, kind, name),
            )
            self.store._conn.commit()
            return cur.rowcount == 1
