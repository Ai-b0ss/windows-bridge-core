"""Durable state of the agent Hub: sessions, owned resources, the request journal and the audit log.

One SQLite file (WAL). Everything an agent owns is a row with an explicit owner, so a restart of
the Hub, of an agent client or of the Bridge loses nothing and never hands one agent's resource
to another. Locks are per resource; there is no global lock for agents to queue behind.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import secrets
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable

SESSION_TTL_SECONDS = 180.0
ORPHAN_TTL_SECONDS = 1800.0
JOURNAL_KEEP_SECONDS = 3 * 86400.0
JOURNAL_UNKNOWN_KEEP_SECONDS = 7 * 86400.0
JOURNAL_KEEP_ROWS = 10000
MAX_JOURNAL_RESPONSE_BYTES = 256 * 1024
AUDIT_KEEP_ROWS = 50000
AUDIT_KEEP_SECONDS = 7 * 86400.0
SESSION_ARCHIVE_KEEP_SECONDS = 7 * 86400.0

_JOURNAL_PRIVATE_KEYS = frozenset({
    "session_secret", "resume_token", "_gateway_attestation",
    "_verified_gateway_principal", "x_ff_hub_key", "x_ff3_key",
})
_JOURNAL_SECRET_TEXT_PATTERNS = (
    re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(
        r"(?i)(?:(?<=[^A-Za-z0-9_-])|^)([\"']?[A-Za-z0-9_-]*(?:session_secret|resume_token|api[_-]?key|access_token|private_key|client_secret|password|passwd)[A-Za-z0-9_-]*[\"']?\s*[:=]\s*)([\"']?)([^\s&;,\"'}\]]{4,})([\"']?)"
    ),
)
_JOURNAL_NON_SECRET_SUFFIXES = ("_required", "_enabled", "_disabled", "_count", "_verified", "_present", "_allowed", "_managed")
_JOURNAL_BOOL_LITERALS = frozenset({"true", "false", "null", "none"})


_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")


def _sanitize_surrogates_text(text: str) -> str:
    """Replace unpaired UTF-16 surrogates (\\uD800-\\uDFFF) with U+FFFD so SQLite/UTF-8 never raise UnicodeEncodeError."""
    if text.isascii():
        return text
    return _SURROGATE_RE.sub("\ufffd", text)


def _sanitize_surrogates_value(value: Any) -> Any:
    if isinstance(value, str):
        return _sanitize_surrogates_text(value)
    if isinstance(value, dict):
        return {
            (_sanitize_surrogates_text(key) if isinstance(key, str) else key): _sanitize_surrogates_value(item)
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_sanitize_surrogates_value(item) for item in value]
    return value


def _safe_json_dumps(value: Any, *, sort_keys: bool = False) -> str:
    return _sanitize_surrogates_text(
        json.dumps(_sanitize_surrogates_value(value), ensure_ascii=False, sort_keys=sort_keys, default=str)
    )


def _scrub_journal_text(text: str) -> str:
    text = _sanitize_surrogates_text(text)
    out = _JOURNAL_SECRET_TEXT_PATTERNS[0].sub(lambda m: m.group(1) + "<redacted>", text)

    def _sub(match: re.Match[str]) -> str:
        prefix = match.group(1)
        val = match.group(3)
        key_clean = prefix.split(":")[0].split("=")[0].strip(" \"'").lower().replace("-", "_")
        if val.lower() in _JOURNAL_BOOL_LITERALS or any(key_clean.endswith(s) for s in _JOURNAL_NON_SECRET_SUFFIXES):
            return match.group(0)
        return prefix + match.group(2) + "<redacted>" + match.group(4)

    return _JOURNAL_SECRET_TEXT_PATTERNS[1].sub(_sub, out)


def _scrub_journal_value(value: Any, *, max_str: int | None = None) -> Any:
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, item in value.items():
            key_str = _sanitize_surrogates_text(str(key))
            if key_str.lower() in _JOURNAL_PRIVATE_KEYS and not isinstance(item, (bool, int, float)):
                out[key_str] = "<redacted>"
            else:
                out[key_str] = _scrub_journal_value(item, max_str=max_str)
        return out
    if isinstance(value, (list, tuple)):
        return [_scrub_journal_value(item, max_str=max_str) for item in value]
    if isinstance(value, str):
        cleaned = _scrub_journal_text(value)
        if max_str is not None and len(cleaned) > max_str:
            cleaned = cleaned[:max_str] + "...<journal_truncated>"
        return cleaned
    return value


def _encode_journal_response(payload: dict[str, Any]) -> str:
    scrubbed = _scrub_journal_value(payload)
    encoded = _safe_json_dumps(scrubbed)
    if len(encoded.encode("utf-8")) > MAX_JOURNAL_RESPONSE_BYTES:
        bounded = _scrub_journal_value(payload, max_str=8192)
        if isinstance(bounded, dict):
            bounded["journal_response_truncated"] = True
        encoded = _safe_json_dumps(bounded)
        if len(encoded.encode("utf-8")) > MAX_JOURNAL_RESPONSE_BYTES:
            encoded = json.dumps(
                {"journal_response_truncated": True, "summary_only": True},
                ensure_ascii=False,
            )
    return encoded
RESOURCE_KINDS = frozenset({
    "browser_tab", "owner_chrome_hidden_target", "window", "process", "terminal",
    "file", "directory", "app_session", "connection", "custom",
})

_SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions(
  session_id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, task_id TEXT NOT NULL,
  secret_hash TEXT NOT NULL, resume_hash TEXT NOT NULL, state TEXT NOT NULL,
  created_at REAL NOT NULL, last_seen_at REAL NOT NULL, closed_at REAL, note TEXT, entry_grant_id TEXT);
CREATE INDEX IF NOT EXISTS sessions_owner ON sessions(agent_id, task_id, state);
CREATE INDEX IF NOT EXISTS sessions_active_created ON sessions(created_at) WHERE state='active';
CREATE TABLE IF NOT EXISTS resources(
  resource_id TEXT PRIMARY KEY, kind TEXT NOT NULL, key TEXT NOT NULL, mode TEXT NOT NULL,
  session_id TEXT NOT NULL, agent_id TEXT NOT NULL, task_id TEXT NOT NULL,
  state TEXT NOT NULL, created_at REAL NOT NULL, released_at REAL, meta TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS resources_key ON resources(kind, key, state);
CREATE INDEX IF NOT EXISTS resources_session ON resources(session_id, state);
CREATE INDEX IF NOT EXISTS resources_held_kind_created ON resources(kind,created_at) WHERE state='held';
CREATE TABLE IF NOT EXISTS journal(
  request_key TEXT PRIMARY KEY, agent_id TEXT NOT NULL, task_id TEXT NOT NULL, op TEXT NOT NULL,
  digest TEXT NOT NULL, state TEXT NOT NULL, boot_id TEXT NOT NULL, started_at REAL NOT NULL,
  finished_at REAL, response TEXT);
CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY AUTOINCREMENT, at REAL NOT NULL, agent_id TEXT, task_id TEXT,
  session_id TEXT, event TEXT NOT NULL, detail TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS permission_requests(
  request_id TEXT PRIMARY KEY, at REAL NOT NULL, agent_id TEXT NOT NULL, task_id TEXT NOT NULL,
  risk_class TEXT NOT NULL, target TEXT NOT NULL, reason TEXT NOT NULL, state TEXT NOT NULL);
"""


class HubError(RuntimeError):
    def __init__(self, code: str, message: str | None = None, /, **details: Any):
        # Positional-only: lower layers legitimately report a `message` among their details.
        super().__init__(code)
        self.code = code
        inner = details.pop("message", None)
        self.message = message or (inner if isinstance(inner, str) and inner else code)
        self.details = details


def _hash(value: str) -> str:
    return hashlib.sha256(_sanitize_surrogates_text(value).encode("utf-8")).hexdigest()


def _ident(value: Any, field: str) -> str:
    if (
        not isinstance(value, str)
        or not 1 <= len(value) <= 128
        or any(ord(ch) < 32 or 0xD800 <= ord(ch) <= 0xDFFF for ch in value)
    ):
        raise HubError("IDENTITY_INVALID", f"{field} must be a short printable string", field=field)
    return value


def _positive_ttl(value: Any, default: float) -> float:
    if type(value) in (int, float) and math.isfinite(value) and value > 0:
        return float(value)
    return float(default)


class HubStore:
    def __init__(self, path: str | Path, *, clock: Callable[[], float] = time.time,
                 session_ttl: float = SESSION_TTL_SECONDS, orphan_ttl: float = ORPHAN_TTL_SECONDS):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.clock = clock
        self.session_ttl = _positive_ttl(session_ttl, SESSION_TTL_SECONDS)
        self.orphan_ttl = _positive_ttl(orphan_ttl, ORPHAN_TTL_SECONDS)
        self.boot_id = uuid.uuid4().hex
        self._lock = threading.RLock()
        self._running: set[str] = set()
        self._db = sqlite3.connect(str(self.path), check_same_thread=False, isolation_level=None, timeout=10)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA synchronous=FULL")
        self._db.executescript(_SCHEMA)
        if "entry_grant_id" not in {row[1] for row in self._db.execute("PRAGMA table_info(sessions)")}:
            self._db.execute("ALTER TABLE sessions ADD COLUMN entry_grant_id TEXT")

    def close(self) -> None:
        with self._lock:
            self._db.close()

    # ---- audit ---------------------------------------------------------------------------
    def audit(self, event: str, *, agent_id: str | None = None, task_id: str | None = None,
              session_id: str | None = None, **detail: Any) -> None:
        safe_agent = _sanitize_surrogates_text(agent_id) if isinstance(agent_id, str) else agent_id
        safe_task = _sanitize_surrogates_text(task_id) if isinstance(task_id, str) else task_id
        safe_sid = _sanitize_surrogates_text(session_id) if isinstance(session_id, str) else session_id
        safe_event = _sanitize_surrogates_text(str(event))
        with self._lock:
            self._db.execute("INSERT INTO audit(at,agent_id,task_id,session_id,event,detail) VALUES(?,?,?,?,?,?)",
                             (self.clock(), safe_agent, safe_task, safe_sid, safe_event,
                              _safe_json_dumps(detail, sort_keys=True)[:8000]))

    def read_audit(self, *, agent_id: str | None = None, task_id: str | None = None, limit: int = 100) -> list[dict]:
        if type(limit) is not int:
            raise HubError("ARGS_INVALID", "limit must be an integer", field="limit")
        if agent_id is not None and not isinstance(agent_id, str):
            raise HubError("ARGS_INVALID", field="agent_id")
        if task_id is not None and not isinstance(task_id, str):
            raise HubError("ARGS_INVALID", field="task_id")
        limit = max(1, min(limit, 1000))
        query, params = "SELECT * FROM audit", []
        clauses = [
            (name, _sanitize_surrogates_text(value))
            for name, value in (("agent_id", agent_id), ("task_id", task_id))
            if value
        ]
        if clauses:
            query += " WHERE " + " AND ".join(f"{name}=?" for name, _ in clauses)
            params = [value for _, value in clauses]
        with self._lock:
            rows = self._db.execute(query + " ORDER BY id DESC LIMIT ?", (*params, limit)).fetchall()
        return [{"at": row["at"], "agent_id": row["agent_id"], "task_id": row["task_id"],
                 "session_id": row["session_id"], "event": row["event"], "detail": json.loads(row["detail"])}
                for row in reversed(rows)]

    # ---- sessions ------------------------------------------------------------------------
    def _session_row(self, session_id: str) -> sqlite3.Row | None:
        return self._db.execute("SELECT * FROM sessions WHERE session_id=?", (session_id,)).fetchone()

    def _is_stale(self, row: sqlite3.Row) -> bool:
        return row["state"] == "active" and self.clock() - row["last_seen_at"] > self.session_ttl

    def open_session(self, agent_id: str, task_id: str, *, resume_token: str | None = None,
                     note: str | None = None, entry_grant_id: str | None = None,
                     entry_secret: str | None = None, supersede_inactive_entry: bool = False) -> dict:
        """Open a session, or take over this agent's earlier session for the same task.

        Taking over an earlier session always needs its resume token. An idle timeout is not
        evidence of identity: another caller can guess an agent_id/task_id.
        """
        agent_id, task_id = _ident(agent_id, "agent_id"), _ident(task_id, "task_id")
        if note is not None and not isinstance(note, str):
            raise HubError("ARGS_INVALID", "note must be a string", field="note", execution_started=False)
        now = self.clock()
        with self._lock:
            previous = self._db.execute(
                "SELECT * FROM sessions WHERE agent_id=? AND task_id=? AND state!='superseded' "
                "ORDER BY created_at DESC, rowid DESC LIMIT 1",
                (agent_id, task_id)).fetchall()
            adopt_previous = True
            for row in previous:
                if entry_grant_id and row["entry_grant_id"] == entry_grant_id and secrets.compare_digest(
                        row["secret_hash"], _hash(entry_secret)):
                    if row["state"] == "expired":
                        adopt_previous = False
                        continue
                    if row["state"] == "active":
                        self._db.execute("UPDATE sessions SET last_seen_at=? WHERE session_id=?", (now, row["session_id"]))
                    return {"session_id": row["session_id"], "state": row["state"], "reused": True,
                            "heartbeat_seconds": self.session_ttl / 3, "session_ttl_seconds": self.session_ttl,
                            "orphan_ttl_seconds": self.orphan_ttl}
                if supersede_inactive_entry and entry_grant_id and row["entry_grant_id"] and row["state"] != "active":
                    adopt_previous = False
                    continue
                token_ok = (not entry_grant_id and not row["entry_grant_id"]
                            and isinstance(resume_token, str) and bool(resume_token)
                            and secrets.compare_digest(row["resume_hash"], _hash(resume_token)))
                if not token_ok:
                    prior_state = row["state"]
                    msg = (
                        "this agent/task was registered earlier; prove ownership with its latest resume_token"
                        if prior_state == "active"
                        else f"this agent/task had a previous {prior_state} session; use a new unique task_id or prove ownership with its latest resume_token"
                    )
                    raise HubError("SESSION_ACTIVE_ELSEWHERE",
                                   msg,
                                   session_id=row["session_id"], session_state=prior_state,
                                   idle_seconds=round(now - row["last_seen_at"], 1),
                                   resume_token_required=True, retry_safe=False)
            session_id = "ses-" + uuid.uuid4().hex
            secret, resume = entry_secret or secrets.token_urlsafe(32), secrets.token_urlsafe(32)
            self._db.execute("BEGIN IMMEDIATE")
            try:
                self._db.execute(
                    "INSERT INTO sessions(session_id,agent_id,task_id,secret_hash,resume_hash,state,created_at,last_seen_at,note,entry_grant_id)"
                    " VALUES(?,?,?,?,?,'active',?,?,?,?)",
                    (session_id, agent_id, task_id, _hash(secret), _hash(resume), now, now,
                     _sanitize_surrogates_text(note or "")[:500],
                     _sanitize_surrogates_text(entry_grant_id) if isinstance(entry_grant_id, str) else entry_grant_id))
                adopted = 0
                for row in previous:
                    if adopt_previous:
                        adopted += self._db.execute(
                            "UPDATE resources SET session_id=? WHERE session_id=? AND state='held'",
                            (session_id, row["session_id"])).rowcount
                    self._db.execute("UPDATE sessions SET state='superseded', closed_at=? WHERE session_id=?",
                                     (now, row["session_id"]))
                self._db.execute("COMMIT")
            except BaseException:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise
        self.audit("session_open", agent_id=agent_id, task_id=task_id, session_id=session_id,
                   resumed_from=[row["session_id"] for row in previous], adopted_resources=adopted,
                   entry_grant_id=entry_grant_id)
        if entry_grant_id:
            return {"session_id": session_id, "state": "active", "reused": False,
                    "heartbeat_seconds": self.session_ttl / 3, "session_ttl_seconds": self.session_ttl,
                    "orphan_ttl_seconds": self.orphan_ttl}
        return {"session_id": session_id, "session_secret": secret, "resume_token": resume,
                "agent_id": agent_id, "task_id": task_id, "resumed": bool(previous), "adopted_resources": adopted,
                "heartbeat_seconds": self.session_ttl / 3, "session_ttl_seconds": self.session_ttl,
                "orphan_ttl_seconds": self.orphan_ttl}

    def authenticate(self, session_id: Any, secret: Any, *, allow_closed: bool = False, touch: bool = True) -> dict:
        if not isinstance(session_id, str) or not isinstance(secret, str):
            raise HubError("SESSION_REQUIRED", "open a session first (session_open)")
        if any(0xD800 <= ord(ch) <= 0xDFFF for ch in session_id):
            raise HubError("SESSION_INVALID", "unknown session or wrong session secret")
        with self._lock:
            row = self._session_row(session_id)
            if row is None or not secrets.compare_digest(row["secret_hash"], _hash(secret)):
                raise HubError("SESSION_INVALID", "unknown session or wrong session secret")
            if row["state"] == "superseded" or (row["state"] != "active" and not allow_closed):
                raise HubError("SESSION_CLOSED", "this session ended; open or resume one", state=row["state"])
            if touch and row["state"] == "active":
                self._db.execute("UPDATE sessions SET last_seen_at=? WHERE session_id=?", (self.clock(), session_id))
        return {"session_id": session_id, "agent_id": row["agent_id"], "task_id": row["task_id"]}

    def close_session(self, session_id: str, *, state: str = "closed",
                      retain_kinds: Any = (), retain_resource_ids: Any = ()) -> list[dict]:
        """End a session and return the resources it still held, for the caller to clean up.

        Resources whose kind is in retain_kinds or whose resource_id is in retain_resource_ids
        stay in state='held' so ownership survives crashes or unconfirmed physical cleanup.
        """
        retained_kinds = set(retain_kinds or ())
        retained_ids = set(retain_resource_ids or ())
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                held = [
                    self._resource(row)
                    for row in self._db.execute(
                        "SELECT * FROM resources WHERE state='held' AND session_id=? ORDER BY created_at",
                        (session_id,),
                    ).fetchall()
                ]
                now = self.clock()
                for item in held:
                    if item["kind"] not in retained_kinds and item["resource_id"] not in retained_ids:
                        self._db.execute(
                            "UPDATE resources SET state='released', released_at=? WHERE resource_id=? AND state='held'",
                            (now, item["resource_id"]),
                        )
                self._db.execute(
                    "UPDATE sessions SET state=?, closed_at=? WHERE session_id=? AND state='active'",
                    (state, now, session_id),
                )
                self._db.execute("COMMIT")
            except BaseException:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise
        return held

    def sessions(self, *, include_closed: bool = False) -> list[dict]:
        with self._lock:
            rows = self._db.execute("SELECT * FROM sessions" + ("" if include_closed else " WHERE state='active'")
                                    + " ORDER BY created_at").fetchall()
            return [{"session_id": row["session_id"], "agent_id": row["agent_id"], "task_id": row["task_id"],
                     "state": "stale" if self._is_stale(row) else row["state"], "created_at": row["created_at"],
                     "idle_seconds": round(self.clock() - row["last_seen_at"], 1),
                     "resources": self._db.execute(
                         "SELECT COUNT(*) FROM resources WHERE session_id=? AND state='held'",
                         (row["session_id"],)).fetchone()[0]} for row in rows]

    def active_entry_sessions(self) -> list[dict]:
        with self._lock:
            rows = self._db.execute(
                "SELECT session_id, agent_id, task_id, entry_grant_id FROM sessions "
                "WHERE state='active' AND entry_grant_id IS NOT NULL").fetchall()
            return [dict(row) for row in rows]

    def is_active_entry_session(self, session_id: str) -> bool:
        with self._lock:
            row = self._session_row(session_id)
            return bool(row and row["entry_grant_id"] and row["state"] == "active")

    def entry_grant_id(self, session_id: str) -> str | None:
        with self._lock:
            row = self._session_row(session_id)
            return str(row["entry_grant_id"]) if row and row["entry_grant_id"] else None

    def expire_sessions(self, *, session_id: str | None = None,
                        retain_kinds: Any = (), state: str = "expired") -> list[dict]:
        """Sessions silent for longer than the orphan window: close them, return what they held."""
        expired = []
        with self._lock:
            query = "SELECT * FROM sessions WHERE state='active' AND ?-last_seen_at>?"
            params: tuple = (self.clock(), self.session_ttl + self.orphan_ttl)
            if session_id is not None:
                query += " AND session_id=?"
                params += (session_id,)
            rows = self._db.execute(query, params).fetchall()
            for row in rows:
                held = self.close_session(row["session_id"], state=state, retain_kinds=retain_kinds)
                expired.append({"session_id": row["session_id"], "agent_id": row["agent_id"],
                                "task_id": row["task_id"], "resources": held})
        for item in expired:
            self.audit("session_expired", agent_id=item["agent_id"], task_id=item["task_id"],
                       session_id=item["session_id"], resources=len(item["resources"]))
        return expired

    # ---- resources -----------------------------------------------------------------------
    @staticmethod
    def _resource(row: sqlite3.Row) -> dict:
        return {"resource_id": row["resource_id"], "kind": row["kind"], "key": row["key"], "mode": row["mode"],
                "session_id": row["session_id"], "agent_id": row["agent_id"], "task_id": row["task_id"],
                "state": row["state"], "created_at": row["created_at"], "meta": json.loads(row["meta"])}

    def _holders(self, kind: str, key: str) -> list[sqlite3.Row]:
        return self._db.execute("SELECT * FROM resources WHERE kind=? AND key=? AND state='held'",
                                (kind, _sanitize_surrogates_text(key))).fetchall()

    def claim(self, session: dict, kind: str, key: str, *, mode: str = "exclusive",
              meta: dict | None = None, wait_seconds: float = 0.0,
              check_access: Callable | None = None) -> dict:
        if not isinstance(kind, str) or kind not in RESOURCE_KINDS:
            raise HubError("RESOURCE_KIND_INVALID", kinds=sorted(RESOURCE_KINDS))
        if mode not in {"exclusive", "shared"}:
            raise HubError("RESOURCE_MODE_INVALID")
        if not isinstance(key, str) or not 1 <= len(key) <= 1024:
            raise HubError("RESOURCE_KEY_INVALID")
        key = _sanitize_surrogates_text(key)
        if type(wait_seconds) not in (int, float) or not 0 <= wait_seconds <= 60:
            raise HubError("RESOURCE_WAIT_INVALID", allowed="0..60 seconds")
        deadline = time.monotonic() + wait_seconds
        while True:
            with self._lock:
                if check_access:
                    check_access()
                self._db.execute("BEGIN IMMEDIATE")
                try:
                    blockers = []
                    own_row = None
                    for row in self._holders(kind, key):
                        if row["session_id"] == session["session_id"]:
                            if row["mode"] == mode:
                                self._db.execute("COMMIT")
                                return {**self._resource(row), "already_held": True}
                            own_row = row
                            continue
                        if mode == "exclusive" or row["mode"] == "exclusive":
                            blockers.append(row)
                    if not blockers:
                        if own_row is not None:
                            updated_meta = _safe_json_dumps(meta) if meta is not None else own_row["meta"]
                            self._db.execute("UPDATE resources SET mode=?, meta=? WHERE resource_id=?",
                                             (mode, updated_meta, own_row["resource_id"]))
                            self._db.execute("COMMIT")
                            row = self._db.execute("SELECT * FROM resources WHERE resource_id=?", (own_row["resource_id"],)).fetchone()
                            return {**self._resource(row), "already_held": True}
                        resource_id = "res-" + uuid.uuid4().hex
                        self._db.execute(
                            "INSERT INTO resources(resource_id,kind,key,mode,session_id,agent_id,task_id,state,created_at,meta)"
                            " VALUES(?,?,?,?,?,?,?,'held',?,?)",
                            (resource_id, kind, key, mode, session["session_id"], session["agent_id"],
                             session["task_id"], self.clock(), _safe_json_dumps(meta or {})))
                        self._db.execute("COMMIT")
                        row = self._db.execute("SELECT * FROM resources WHERE resource_id=?", (resource_id,)).fetchone()
                        return {**self._resource(row), "already_held": False}
                    self._db.execute("ROLLBACK")
                except BaseException:
                    if self._db.in_transaction:
                        self._db.execute("ROLLBACK")
                    raise
            if time.monotonic() >= deadline:
                holder = blockers[0]
                details = {} if check_access else {
                    "held_by": {"agent_id": holder["agent_id"], "task_id": holder["task_id"], "mode": holder["mode"]}}
                raise HubError("RESOURCE_BUSY", "another agent holds this resource", kind=kind, key=key,
                               retry_safe=True, retry_after_ms=1000, **details)
            time.sleep(0.05)

    def release(self, session: dict, *, resource_id: str | None = None, kind: str | None = None,
                key: str | None = None) -> dict:
        if resource_id is not None and not isinstance(resource_id, str):
            raise HubError("ARGS_INVALID", field="resource_id")
        if kind is not None and not isinstance(kind, str):
            raise HubError("ARGS_INVALID", field="kind")
        if key is not None and not isinstance(key, str):
            raise HubError("ARGS_INVALID", field="key")
        with self._lock:
            if resource_id:
                rows = self._db.execute("SELECT * FROM resources WHERE resource_id=? AND state='held'", (resource_id,)).fetchall()
            else:
                rows = [row for row in self._holders(str(kind), str(key))]
            mine = [row for row in rows if row["session_id"] == session["session_id"]]
            if rows and not mine:
                raise HubError("RESOURCE_NOT_OWNED", "this resource belongs to another agent")
            now = self.clock()
            for row in mine:
                self._db.execute("UPDATE resources SET state='released', released_at=? WHERE resource_id=?",
                                 (now, row["resource_id"]))
        return {"released": len(mine)}

    def release_resources_by_ids(self, resource_ids: list[str] | set[str]) -> list[dict]:
        """Atomically release specific held resource_ids (internal Hub lifecycle use)."""
        ids = [rid for rid in resource_ids if isinstance(rid, str) and rid]
        if not ids:
            return []
        released: list[dict] = []
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                now = self.clock()
                for rid in ids:
                    row = self._db.execute("SELECT * FROM resources WHERE resource_id=? AND state='held'", (rid,)).fetchone()
                    if row is not None:
                        self._db.execute("UPDATE resources SET state='released', released_at=? WHERE resource_id=?", (now, rid))
                        released.append(self._resource(row))
                self._db.execute("COMMIT")
            except BaseException:
                if self._db.in_transaction:
                    self._db.execute("ROLLBACK")
                raise
        return released

    def owner_of(self, kind: str, key: str) -> dict | None:
        if not isinstance(kind, str) or not isinstance(key, str):
            return None
        with self._lock:
            rows = self._holders(kind, key)
        return self._resource(rows[0]) if rows else None

    def require_owned(self, session: dict, kind: str, key: str) -> dict:
        if not isinstance(kind, str) or not isinstance(key, str):
            raise HubError("RESOURCE_NOT_FOUND", kind=kind, key=key)
        with self._lock:
            holders = self._holders(kind, key)
        if not holders:
            raise HubError("RESOURCE_NOT_FOUND", kind=kind, key=key)
        for owner in holders:
            if owner["session_id"] == session["session_id"]:
                return self._resource(owner)
        raise HubError("RESOURCE_NOT_OWNED", "this resource belongs to another agent", kind=kind)

    def resources(self, *, session_id: str | None = None, kind: str | None = None) -> list[dict]:
        query, params = "SELECT * FROM resources WHERE state='held'", []
        for name, value in (("session_id", session_id), ("kind", kind)):
            if value:
                query += f" AND {name}=?"
                params.append(value)
        with self._lock:
            return [self._resource(row) for row in self._db.execute(query + " ORDER BY created_at", params).fetchall()]

    def drop_resources(self, kind: str) -> list[dict]:
        """Release every held resource of a kind whose real object cannot have survived (Hub restart)."""
        with self._lock:
            held = self.resources(kind=kind)
            self._db.execute("UPDATE resources SET state='released', released_at=? WHERE kind=? AND state='held'",
                             (self.clock(), kind))
        return held

    def update_resource_meta(self, resource_id: str, meta: dict) -> None:
        with self._lock:
            self._db.execute("UPDATE resources SET meta=? WHERE resource_id=?",
                             (_safe_json_dumps(meta), resource_id))

    # ---- request journal -----------------------------------------------------------------
    def journal_execute(self, session: dict, request_key: Any, op: str, payload: Any, run: Callable[[], dict]) -> dict:
        """Run a mutating operation at most once per request_key.

        A repeated key with the same payload returns the recorded outcome. If the Hub died while
        the operation was running, the outcome is unknown and is reported as such: the caller
        must look at the real state before deciding anything, and the Hub never replays it.
        """
        if request_key is None:
            raise HubError("REQUEST_KEY_REQUIRED", "effectful requests require a stable request_key; keep it for request_status",
                           execution_started=False, retry_safe=False)
        if (
            not isinstance(request_key, str)
            or not 8 <= len(request_key) <= 200
            or any(0xD800 <= ord(ch) <= 0xDFFF for ch in request_key)
        ):
            raise HubError("REQUEST_KEY_INVALID", "request_key is a stable string of 8..200 characters")
        safe_op = _sanitize_surrogates_text(str(op))
        key = f"{session['agent_id']}\x1f{session['task_id']}\x1f{request_key}"
        digest = _hash(_safe_json_dumps([safe_op, payload], sort_keys=True))
        with self._lock:
            row = self._db.execute("SELECT * FROM journal WHERE request_key=?", (key,)).fetchone()
            if row is not None:
                if row["digest"] != digest:
                    raise HubError("REQUEST_KEY_REUSED", "this request_key was used for a different request", retry_safe=False)
                if row["state"] == "started":
                    if key in self._running and row["boot_id"] == self.boot_id:
                        raise HubError("REQUEST_IN_PROGRESS", "the same request is still running", retry_safe=True, retry_after_ms=1000)
                    self._db.execute("UPDATE journal SET state='unknown', finished_at=? WHERE request_key=?", (self.clock(), key))
                    row = self._db.execute("SELECT * FROM journal WHERE request_key=?", (key,)).fetchone()
                if row["state"] == "unknown":
                    raise HubError("REQUEST_OUTCOME_UNKNOWN",
                                   "the operation was started and its result was lost; verify the real state, do not repeat blindly",
                                   request_key=request_key, started_at=row["started_at"], retry_safe=False,
                                   automatic_replay=False)
                if row["state"] in {"completed", "failed"}:
                    stored = json.loads(row["response"])
                    if row["state"] == "failed":
                        if stored.get("retry_safe") is True:
                            self._db.execute("DELETE FROM journal WHERE request_key=?", (key,))
                        else:
                            raise HubError(stored["code"], stored.get("message"), **{**stored.get("details", {}), "deduplicated": True})
                    else:
                        return {**stored, "deduplicated": True}
            self._db.execute(
                "INSERT INTO journal(request_key,agent_id,task_id,op,digest,state,boot_id,started_at) VALUES(?,?,?,?,?,'started',?,?)",
                (key, session["agent_id"], session["task_id"], safe_op, digest, self.boot_id, self.clock()))
            self._running.add(key)
        try:
            result = run()
        except HubError as exc:
            with self._lock:
                state = "unknown" if exc.details.get("outcome_unknown") is True else "failed"
                self._db.execute("UPDATE journal SET state=?, finished_at=?, response=? WHERE request_key=?",
                                 (state, self.clock(), _encode_journal_response({
                                     "code": exc.code, "message": exc.message, "details": exc.details,
                                     "retry_safe": exc.details.get("retry_safe") is True
                                     and exc.details.get("attempted") is not True,
                                 }), key))
                self._running.discard(key)
            raise
        except BaseException:
            with self._lock:
                self._db.execute("UPDATE journal SET state='unknown', finished_at=? WHERE request_key=?", (self.clock(), key))
                self._running.discard(key)
            raise
        with self._lock:
            self._db.execute("UPDATE journal SET state='completed', finished_at=?, response=? WHERE request_key=?",
                             (self.clock(), _encode_journal_response(result), key))
            self._running.discard(key)
        return {**_sanitize_surrogates_value(result), "deduplicated": False}

    def journal_status(self, session: dict, request_key: str) -> dict:
        safe_rk = _sanitize_surrogates_text(str(request_key))
        key = f"{session['agent_id']}\x1f{session['task_id']}\x1f{safe_rk}"
        with self._lock:
            row = self._db.execute("SELECT * FROM journal WHERE request_key=?", (key,)).fetchone()
            if row is None:
                return {"request_key": safe_rk, "state": "not_found", "execution_started": False}
            state = row["state"]
            if state == "started" and not (key in self._running and row["boot_id"] == self.boot_id):
                state = "unknown"
        response = json.loads(row["response"]) if row["response"] else None
        execution_started = not (
            state == "failed"
            and isinstance(response, dict)
            and isinstance(response.get("details"), dict)
            and response["details"].get("execution_started") is False
        )
        return {"request_key": safe_rk, "state": state, "op": row["op"], "started_at": row["started_at"],
                "finished_at": row["finished_at"], "execution_started": execution_started, "automatic_replay": False,
                "response": response}

    # ---- permission requests -------------------------------------------------------------
    def record_permission_request(self, session: dict, risk_class: str, target: dict, reason: str) -> dict:
        safe_risk = _sanitize_surrogates_text(str(risk_class))
        safe_reason = _sanitize_surrogates_text(str(reason))[:500]
        target_json = _safe_json_dumps(target)
        signature = _hash(_safe_json_dumps([session["agent_id"], session["task_id"], safe_risk, target],
                                           sort_keys=True))[:24]
        with self._lock:
            row = self._db.execute("SELECT * FROM permission_requests WHERE request_id=?", (signature,)).fetchone()
            if row is None:
                self._db.execute("INSERT INTO permission_requests VALUES(?,?,?,?,?,?,?,'pending')",
                                 (signature, self.clock(), session["agent_id"], session["task_id"], safe_risk,
                                  target_json, safe_reason))
                return {"request_id": signature, "state": "pending", "repeated": False}
            if row["state"] != "pending":
                # A previously resolved request must become pending again if the
                # grant later expired or was revoked and the agent asks anew.
                self._db.execute(
                    "UPDATE permission_requests SET at=?, task_id=?, reason=?, state='pending' WHERE request_id=?",
                    (self.clock(), session["task_id"], safe_reason, signature))
                return {"request_id": signature, "state": "pending", "repeated": False}
        return {"request_id": signature, "state": "pending", "repeated": True}

    def permission_requests(self, state: str = "pending") -> list[dict]:
        with self._lock:
            rows = self._db.execute("SELECT * FROM permission_requests WHERE state=? ORDER BY at", (state,)).fetchall()
        return [{**dict(row), "target": json.loads(row["target"])} for row in rows]

    def resolve_permission_request(self, request_id: str, state: str) -> bool:
        with self._lock:
            return self._db.execute("UPDATE permission_requests SET state=? WHERE request_id=?", (state, request_id)).rowcount > 0

    # ---- maintenance ---------------------------------------------------------------------
    def maintain(self) -> dict:
        with self._lock:
            now = self.clock()
            journal = self._db.execute("DELETE FROM journal WHERE state IN ('completed','failed') AND finished_at<?",
                                       (now - JOURNAL_KEEP_SECONDS,)).rowcount
            journal += self._db.execute(
                "DELETE FROM journal WHERE state != 'started' AND COALESCE(finished_at, started_at)<?",
                (now - JOURNAL_UNKNOWN_KEEP_SECONDS,),
            ).rowcount
            journal += self._db.execute(
                "DELETE FROM journal WHERE state IN ('completed','failed') AND request_key NOT IN ("
                "SELECT request_key FROM journal WHERE state IN ('completed','failed') "
                "ORDER BY COALESCE(finished_at, started_at) DESC LIMIT ?)",
                (JOURNAL_KEEP_ROWS,),
            ).rowcount
            released = self._db.execute("DELETE FROM resources WHERE state='released' AND released_at<?",
                                        (now - JOURNAL_KEEP_SECONDS,)).rowcount
            sessions_pruned = self._db.execute(
                "DELETE FROM sessions WHERE state != 'active' AND COALESCE(closed_at, last_seen_at)<?",
                (now - SESSION_ARCHIVE_KEEP_SECONDS,),
            ).rowcount
            perm_expired = self._db.execute("UPDATE permission_requests SET state='expired' WHERE state='pending' AND at<?",
                                            (now - 86400,)).rowcount
            audit = self._db.execute("DELETE FROM audit WHERE at<?", (now - AUDIT_KEEP_SECONDS,)).rowcount
            top = self._db.execute("SELECT MAX(id) FROM audit").fetchone()[0] or 0
            audit += self._db.execute("DELETE FROM audit WHERE id<=?", (top - AUDIT_KEEP_ROWS,)).rowcount
            auto_vac = self._db.execute("PRAGMA auto_vacuum").fetchone()[0]
            freelist = self._db.execute("PRAGMA freelist_count").fetchone()[0]
            if auto_vac == 2 and freelist > 0:
                self._db.execute("PRAGMA incremental_vacuum(8192)").fetchall()
            elif freelist > 16384:
                self._db.execute("PRAGMA auto_vacuum=INCREMENTAL")
                self._db.execute("VACUUM")
            self._db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        return {
            "journal_rows_removed": journal,
            "resource_rows_removed": released,
            "session_rows_removed": sessions_pruned,
            "audit_rows_removed": audit,
            "permission_requests_expired": perm_expired,
        }
