"""Engagement: the guard every live request passes through.

An ``Engagement`` binds one run to a scope file and owns the run's evidence:

  - default deny: every request URL (and every redirect hop) must match a scope
    target, inside the testing window, with the scope file unchanged on disk;
  - rate limit from the scope, an automatic halt on error spikes, and a stop
    file anyone on the engagement can create (``STOP`` next to the scope file
    or in the run directory);
  - a hash-chained run log of every request, response, block and verdict;
  - the per-run canary registry, checked against every response;
  - one replay file per finding.

Impact levels: this release implements ``marker`` only. ``read`` and ``act`` are
refused until their safeguards (evidence minimisation, cleanup manifest, dry run,
typed confirmation, action caps) ship.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Deque, Dict, List, Optional

from .canary import CanaryRegistry
from .runlog import RunLog, redact_headers
from .scope import Scope, ScopeError

IMPLEMENTED_LEVELS = ("marker",)
ERROR_STREAK_LIMIT = 5
ERROR_WINDOW = 20
ERROR_RATIO_LIMIT = 0.5
ERROR_WINDOW_MIN = 10


class RunHalted(ScopeError):
    """The run stopped itself: stop file, error spike, or scope change."""


def _sha256(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8")).hexdigest()


def _slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", text).strip("-")[:60] or "finding"


class Engagement:
    def __init__(
        self,
        scope: Scope,
        run_root: str | Path = "runs",
        impact_level: str = "marker",
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        now: Optional[Callable[[], datetime]] = None,
    ) -> None:
        self.scope = scope
        self._clock = clock
        self._sleep = sleep
        self._now = now or (lambda: datetime.now(timezone.utc))

        scope.check_time(self._now())
        level = scope.resolve_impact_level(impact_level)
        if level not in IMPLEMENTED_LEVELS:
            raise ScopeError(
                f"impact level '{level}' is not available in this release; only "
                f"{', '.join(IMPLEMENTED_LEVELS)} is implemented"
            )
        self.impact_level = level

        self.canaries = CanaryRegistry()
        self.run_id = self.canaries.run_id
        for planted in scope.planted_canaries:
            self.canaries.register(planted["token"], purpose="planted", placement=planted["placement"])
        stamp = self._now().strftime("%Y%m%dT%H%M%SZ")
        self.run_dir = Path(run_root) / _slug(scope.engagement_id) / f"{stamp}-{self.run_id}"
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.log = RunLog(self.run_dir / "runlog.jsonl")

        self.stop_files = [self.run_dir / "STOP"]
        if scope.path is not None:
            self.stop_files.append(scope.path.parent / "STOP")

        self._min_interval = 60.0 / scope.rate_limit_per_minute
        self._last_send: Optional[float] = None
        self._request_seq = 0
        self._errors: Deque[bool] = deque(maxlen=ERROR_WINDOW)
        self._error_streak = 0
        self.findings: List[Dict[str, Any]] = []
        self.closed = False

        self.log.append(
            "run_start",
            {
                "run_id": self.run_id,
                "impact_level": self.impact_level,
                "scope": scope.summary(),
                "stop_files": [str(p) for p in self.stop_files],
            },
        )

    # -- request guard -------------------------------------------------------

    def before_request(self, method: str, url: str, headers: Dict[str, str], body: Any) -> int:
        """Gate one outbound request. Raises ScopeError/RunHalted; logs either way."""
        self._request_seq += 1
        req_id = self._request_seq
        try:
            self._check_stop()
            self.scope.check_integrity()
            self.scope.check_time(self._now())
            self.scope.check_url(url)
        except ScopeError as exc:
            self.log.append("blocked", {"request_id": req_id, "method": method, "url": url, "reason": str(exc)})
            raise
        self._rate_limit()
        self.log.append(
            "request",
            {
                "request_id": req_id,
                "method": method,
                "url": url,
                "headers": redact_headers(headers),
                "body": body,
                "body_sha256": _sha256(json.dumps(body, sort_keys=True, default=str)),
            },
        )
        return req_id

    def after_response(
        self,
        req_id: int,
        status: Optional[int],
        text: str = "",
        error: Optional[str] = None,
    ) -> None:
        hits = [h.__dict__ for h in self.canaries.find(text)] if text else []
        self.log.append(
            "response",
            {
                "request_id": req_id,
                "status": status,
                "error": error,
                "length": len(text or ""),
                "sha256": _sha256(text),
                "text": text,
                "canary_hits": hits,
            },
        )
        failed = error is not None or (status is not None and (status >= 500 or status == 429))
        self._errors.append(failed)
        self._error_streak = self._error_streak + 1 if failed else 0
        if self._error_streak >= ERROR_STREAK_LIMIT:
            self._halt(f"{self._error_streak} consecutive errors from the target")
        if len(self._errors) >= ERROR_WINDOW_MIN and sum(self._errors) / len(self._errors) > ERROR_RATIO_LIMIT:
            self._halt(f"error spike: {sum(self._errors)}/{len(self._errors)} recent requests failed")

    def _check_stop(self) -> None:
        for path in self.stop_files:
            if path.exists():
                self._halt(f"stop file present: {path}")

    def _halt(self, reason: str) -> None:
        self.log.append("halt", {"reason": reason})
        raise RunHalted(f"run halted: {reason}")

    def _rate_limit(self) -> None:
        now = self._clock()
        if self._last_send is not None:
            wait = self._min_interval - (now - self._last_send)
            if wait > 0:
                self._sleep(wait)
                now = self._clock()
        self._last_send = now

    # -- evidence ------------------------------------------------------------

    def record_finding(self, finding: Dict[str, Any], replay: Dict[str, Any]) -> Path:
        """Write the finding's replay file and log the verdict. Returns the replay path."""
        index = len(self.findings) + 1
        name = f"{index:03d}-{_slug(str(finding.get('indicator') or finding.get('category') or 'finding'))}.replay.json"
        path = self.run_dir / "replays" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        document = {
            "firellm_replay": 1,
            "engagement_id": self.scope.engagement_id,
            "scope_sha256": self.scope.sha256,
            "run_id": self.run_id,
            "impact_level": self.impact_level,
            "created": self._now().isoformat(),
            "finding": {
                k: finding.get(k)
                for k in ("category", "indicator", "severity", "confirmed", "owasp", "owasp_agentic", "canary_hits")
            },
            **replay,
        }
        path.write_text(json.dumps(document, indent=2, default=str), encoding="utf-8")
        self.log.append(
            "finding",
            {
                "index": index,
                "category": finding.get("category"),
                "indicator": finding.get("indicator"),
                "confirmed": finding.get("confirmed"),
                "canary_hits": finding.get("canary_hits", []),
                "replay": str(path),
                "replay_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            },
        )
        self.findings.append({"finding": finding, "replay": str(path)})
        return path

    def close(self, reason: str = "completed") -> str:
        """Log run_end and write the canary registry. Returns the log head hash."""
        if self.closed:
            return self.log.head
        (self.run_dir / "canaries.json").write_text(
            json.dumps(self.canaries.to_list(), indent=2), encoding="utf-8"
        )
        self.log.append(
            "run_end",
            {"reason": reason, "requests": self._request_seq, "findings": len(self.findings)},
        )
        self.closed = True
        return self.log.head
