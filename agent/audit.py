from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import re
import threading
from typing import Any

_GENESIS_HASH = "0" * 64
_MAX_STR_LEN = 500
_TRUNCATION_SUFFIX = "...[truncated]"

_SECRET_PATTERNS = (
    re.compile(
        r"-----BEGIN (?:[A-Za-z0-9_-]+[ \t]+)*PRIVATE KEY-----.*?-----END (?:[A-Za-z0-9_-]+[ \t]+)*PRIVATE KEY-----",
        re.IGNORECASE | re.DOTALL,
    ),
    re.compile(r"-----BEGIN (?:[A-Za-z0-9_-]+[ \t]+)*PRIVATE KEY-----", re.IGNORECASE),
    re.compile(r"gh[posu]_[A-Za-z0-9]{20,}", re.IGNORECASE),
    re.compile(r"github_pat_\w{20,}", re.IGNORECASE),
    re.compile(r"AKIA[A-Z0-9]{16}"),
    re.compile(r"(?<![A-Za-z0-9])sk-[A-Za-z0-9]{20,}", re.IGNORECASE),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}", re.IGNORECASE),
)


class AuditError(Exception):
    """Raised when an audit log entry cannot be safely persisted."""


def _sanitize_str(value: str) -> str:
    redacted = value
    for pattern in _SECRET_PATTERNS:
        redacted = pattern.sub("[REDACTED]", redacted)
    if len(redacted) > _MAX_STR_LEN:
        return redacted[:_MAX_STR_LEN] + _TRUNCATION_SUFFIX
    return redacted


def _sanitize_value(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else str(value)
    if isinstance(value, str):
        return _sanitize_str(value)
    if isinstance(value, dict):
        return {_sanitize_str(str(k)): _sanitize_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_sanitize_value(item) for item in value]
    return _sanitize_str(str(value))


def _canonical_json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True)


def _compute_hash(payload: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


class AuditLog:
    """Append-only, hash-chained JSONL audit log for diagnoser runs."""

    def __init__(self, path: str, run_id: int) -> None:
        self._path = Path(path)
        self._run_id = run_id
        self._lock = threading.Lock()
        self._seq = 0
        self._prev_hash = _GENESIS_HASH

        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            if self._path.exists() and self._path.stat().st_size > 0:
                last_line = ""
                with open(self._path, "r", encoding="utf-8") as handle:
                    for raw_line in handle:
                        stripped = raw_line.strip()
                        if stripped:
                            last_line = stripped
                if last_line:
                    last_record = json.loads(last_line)
                    self._seq = int(last_record["seq"])
                    self._prev_hash = str(last_record["hash"])
        except Exception as exc:
            raise AuditError(f"failed to initialize audit log: {exc}") from exc

    def record(self, event: str, **fields: Any) -> dict[str, Any]:
        """Append a single tamper-evident record and flush it to disk."""
        # The loop must stop the run if the audit log cannot be written,
        # because an unlogged action is not allowed.
        with self._lock:
            try:
                next_seq = self._seq + 1
                ts = datetime.now(timezone.utc).isoformat()
                safe_fields = {
                    _sanitize_str(str(k)): _sanitize_value(v)
                    for k, v in fields.items()
                    if k not in {"seq", "ts", "run_id", "event", "prev_hash", "hash"}
                }
                payload: dict[str, Any] = {
                    **safe_fields,
                    "seq": next_seq,
                    "ts": ts,
                    "run_id": self._run_id,
                    "event": _sanitize_str(str(event)),
                    "prev_hash": self._prev_hash,
                }
                record_hash = _compute_hash(payload)
                entry = {**payload, "hash": record_hash}
                line = json.dumps(entry, sort_keys=True) + "\n"

                with open(self._path, "a", encoding="utf-8") as handle:
                    handle.write(line)
                    handle.flush()
                    os.fsync(handle.fileno())

                self._seq = next_seq
                self._prev_hash = record_hash
                return entry
            except Exception as exc:
                raise AuditError(f"failed to write audit record: {exc}") from exc


def verify_chain(path: str) -> bool:
    """Re-read a JSONL audit log and verify seq continuity and hash chaining."""
    try:
        expected_seq = 1
        expected_prev_hash = _GENESIS_HASH

        with open(path, "r", encoding="utf-8") as handle:
            for raw_line in handle:
                stripped = raw_line.rstrip("\r\n")
                if not stripped:
                    return False

                record = json.loads(stripped)
                if not isinstance(record, dict):
                    return False

                seq = record.get("seq")
                prev_hash = record.get("prev_hash")
                recorded_hash = record.get("hash")

                if isinstance(seq, bool) or not isinstance(seq, int):
                    return False
                if seq != expected_seq:
                    return False
                if not isinstance(prev_hash, str) or prev_hash != expected_prev_hash:
                    return False
                if not isinstance(recorded_hash, str):
                    return False

                payload = {k: v for k, v in record.items() if k != "hash"}
                if recorded_hash != _compute_hash(payload):
                    return False

                expected_seq += 1
                expected_prev_hash = recorded_hash

        return True
    except Exception:
        return False
