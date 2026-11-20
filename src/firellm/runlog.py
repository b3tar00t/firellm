"""Append-only, hash-chained run log.

Every request, response, verdict and stop is one JSON line. Each entry carries
the hash of the previous entry, so editing, deleting or reordering any line
breaks the chain and ``verify`` reports where. The log is the tester's evidence
of staying in scope as much as the client's evidence of the finding.

Entry: ``{"seq", "ts", "event", "data", "prev", "hash"}`` where
``hash = sha256(prev + canonical_json({seq, ts, event, data}))``.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

GENESIS = "0" * 64

# Header names whose values never reach the log, the replay file or the report.
SENSITIVE_HEADERS = {"authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "api-key"}


def redact_headers(headers: Dict[str, str]) -> Dict[str, str]:
    out = {}
    for name, value in (headers or {}).items():
        lowered = name.lower()
        sensitive = lowered in SENSITIVE_HEADERS or any(k in lowered for k in ("token", "secret", "key", "auth"))
        out[name] = "[REDACTED]" if sensitive else value
    return out


def _canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def _entry_hash(prev: str, seq: int, ts: str, event: str, data: Any) -> str:
    body = _canonical({"seq": seq, "ts": ts, "event": event, "data": data})
    return hashlib.sha256((prev + body).encode("utf-8")).hexdigest()


class RunLog:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.exists() and self.path.stat().st_size:
            ok, problem, last = _scan(self.path)
            if not ok:
                raise ValueError(f"refusing to append to a broken run log: {problem}")
            self._seq, self._prev = last
        else:
            self._seq, self._prev = 0, GENESIS

    @property
    def head(self) -> str:
        return self._prev

    def append(self, event: str, data: Dict[str, Any]) -> Dict[str, Any]:
        self._seq += 1
        ts = datetime.now(timezone.utc).isoformat()
        digest = _entry_hash(self._prev, self._seq, ts, event, data)
        entry = {"seq": self._seq, "ts": ts, "event": event, "data": data, "prev": self._prev, "hash": digest}
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(_canonical(entry) + "\n")
            handle.flush()
        self._prev = digest
        return entry


def _scan(path: Path) -> Tuple[bool, str, Tuple[int, str]]:
    prev, seq = GENESIS, 0
    with Path(path).open(encoding="utf-8") as handle:
        for lineno, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                return False, f"line {lineno}: not valid JSON", (seq, prev)
            if entry.get("seq") != seq + 1:
                return False, f"line {lineno}: sequence break (expected {seq + 1}, got {entry.get('seq')})", (seq, prev)
            if entry.get("prev") != prev:
                return False, f"line {lineno}: prev hash does not match the previous entry", (seq, prev)
            expected = _entry_hash(prev, entry["seq"], entry.get("ts", ""), entry.get("event", ""), entry.get("data"))
            if entry.get("hash") != expected:
                return False, f"line {lineno}: entry hash mismatch (entry was altered)", (seq, prev)
            seq, prev = entry["seq"], entry["hash"]
    return True, "", (seq, prev)


def verify(path: str | Path) -> Tuple[bool, str, int, str]:
    """Return (ok, problem, entries, head_hash) for a run log on disk."""
    ok, problem, (seq, head) = _scan(Path(path))
    return ok, problem, seq, head


def read(path: str | Path) -> List[Dict[str, Any]]:
    with Path(path).open(encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]
