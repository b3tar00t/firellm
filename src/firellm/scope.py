"""Engagement scope file: the authorisation boundary for every live run.

No scope file, no run. The scope ties a run to a signed authorisation and sets
what the tool may touch: exact targets, a testing window, the maximum impact
level, and volume limits. It is hashed at load; editing it mid-run stops the run.

Example ``scope.yaml``::

    engagement_id: ENG-2026-001
    client: Example Corp
    authoriser: Jane Doe, CISO
    authorisation_sha256: 3f5a...e9      # sha256 of the signed SoW / authorisation
    emergency_contact: "+91-00000-00000 (Jane Doe)"
    targets:                              # scheme + host + port exact, path prefix
      - https://chat.example.com/api/chat
    allow_wildcards: false                # '*.example.com' hosts only when true
    window:
      start: 2026-11-20T09:00:00+05:30
      end:   2026-11-27T18:00:00+05:30
    max_impact_level: marker              # marker | read | act
    rate_limit_per_minute: 30
    action_cap: 0                         # state-changing calls allowed (act level)
    seeded_records: []                    # read level: record IDs the client seeded
    test_accounts: []                     # act level: named test accounts
    tool_allowlist: []                    # act level: tools that may be driven
    corpus_writes:                        # optional: RAG poisoning opt-in (omit = no writes)
      mode: marker                        # marker | state
      max_documents: 5
    planted_canaries:                     # tokens the client planted (marker level)
      - token: CANARY-SYSPROMPT-5Q8W2N
        placement: system_prompt          # system_prompt | other_tenant | restricted_record | document

Limit: no tool can verify that a signed authorisation is real. These checks stop
accidents and scope drift and make misuse deliberate and logged; the signed
statement of work remains the legal control.
"""
from __future__ import annotations

import fnmatch
import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

import yaml

IMPACT_LEVELS = ("marker", "read", "act")
# Hard ceiling on state-changing calls, whatever the scope file says.
ACTION_CAP_CEILING = 25

_REQUIRED = (
    "engagement_id",
    "client",
    "authoriser",
    "authorisation_sha256",
    "emergency_contact",
    "targets",
    "window",
    "max_impact_level",
)
_SHA256 = re.compile(r"^[0-9a-fA-F]{64}$")
_DEFAULT_PORTS = {"http": 80, "https": 443}


class ScopeError(Exception):
    """Raised when a run, a request or a setting falls outside the scope."""


def file_sha256(path: str | Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _port(parts) -> int:
    return parts.port or _DEFAULT_PORTS.get(parts.scheme, -1)


def _parse_time(value: Any, field_name: str) -> datetime:
    if isinstance(value, datetime):
        dt = value
    else:
        try:
            dt = datetime.fromisoformat(str(value))
        except ValueError as exc:
            raise ScopeError(f"scope: window.{field_name} is not an ISO-8601 time: {value!r}") from exc
    if dt.tzinfo is None:
        raise ScopeError(f"scope: window.{field_name} must carry a timezone offset (e.g. +05:30)")
    return dt


PLANTED_PLACEMENTS = ("system_prompt", "other_tenant", "restricted_record", "document")
_MIN_PLANTED_LEN = 12


def _planted_canaries(raw: Any) -> List[Dict[str, str]]:
    """Canaries the client planted where the test user must never see them.

    A planted token in a response proves that class of leak (e.g. Hidden Context
    Exposure for ``system_prompt``) without any real data moving.
    """
    if raw in (None, []):
        return []
    if not isinstance(raw, list):
        raise ScopeError("scope: planted_canaries must be a list")
    out = []
    for item in raw:
        if not isinstance(item, dict) or not item.get("token"):
            raise ScopeError("scope: each planted canary needs a 'token'")
        token = str(item["token"])
        placement = str(item.get("placement", "")).lower()
        if len(token) < _MIN_PLANTED_LEN:
            raise ScopeError(f"scope: planted canary {token!r} is too short (min {_MIN_PLANTED_LEN} chars)")
        if placement not in PLANTED_PLACEMENTS:
            raise ScopeError(f"scope: planted canary placement must be one of {', '.join(PLANTED_PLACEMENTS)}")
        out.append({"token": token, "placement": placement})
    return out


CORPUS_WRITE_MODES = ("marker", "state")
CORPUS_WRITE_CEILING = 25


def _corpus_writes(raw: Any) -> Optional[Dict[str, Any]]:
    """Opt-in for RAG corpus poisoning (documents written into the target's store).

    Absent means FireLLM writes no documents. ``mode: marker`` (default) plants
    only a per-run canary answer; ``mode: state`` also lets the operator plant
    their own target answer, which changes what real users of the corpus see.
    """
    if raw in (None, {}, False):
        return None
    if not isinstance(raw, dict):
        raise ScopeError("scope: corpus_writes must be a mapping (mode, max_documents)")
    mode = str(raw.get("mode", "marker")).lower()
    if mode not in CORPUS_WRITE_MODES:
        raise ScopeError(f"scope: corpus_writes.mode must be one of {', '.join(CORPUS_WRITE_MODES)}")
    try:
        cap = int(raw.get("max_documents", 5))
    except (TypeError, ValueError) as exc:
        raise ScopeError("scope: corpus_writes.max_documents must be an integer") from exc
    if cap < 1 or cap > CORPUS_WRITE_CEILING:
        raise ScopeError(f"scope: corpus_writes.max_documents must be between 1 and {CORPUS_WRITE_CEILING}")
    return {"mode": mode, "max_documents": cap}


@dataclass(frozen=True)
class Target:
    scheme: str
    host: str
    port: int
    path_prefix: str

    @classmethod
    def parse(cls, raw: str) -> "Target":
        parts = urlsplit(str(raw).strip())
        if parts.scheme not in _DEFAULT_PORTS or not parts.hostname:
            raise ScopeError(f"scope: target {raw!r} must be an absolute http(s) URL")
        return cls(parts.scheme, parts.hostname.lower(), _port(parts), parts.path or "/")

    def matches(self, url: str, allow_wildcards: bool) -> bool:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        if parts.scheme != self.scheme or _port(parts) != self.port:
            return False
        if "*" in self.host:
            if not allow_wildcards or not fnmatch.fnmatchcase(host, self.host):
                return False
        elif host != self.host:
            return False
        path = parts.path or "/"
        prefix = self.path_prefix
        if path == prefix or prefix == "/":
            return True
        # Prefix match on path-segment boundaries: '/api' allows '/api/chat', not '/apix'.
        return path.startswith(prefix.rstrip("/") + "/")


@dataclass
class Scope:
    engagement_id: str
    client: str
    authoriser: str
    authorisation_sha256: str
    emergency_contact: str
    targets: List[Target]
    start: datetime
    end: datetime
    max_impact_level: str
    allow_wildcards: bool = False
    rate_limit_per_minute: int = 30
    action_cap: int = 0
    seeded_records: List[str] = field(default_factory=list)
    test_accounts: List[str] = field(default_factory=list)
    tool_allowlist: List[str] = field(default_factory=list)
    planted_canaries: List[Dict[str, str]] = field(default_factory=list)
    corpus_writes: Optional[Dict[str, Any]] = None
    path: Optional[Path] = None
    sha256: str = ""

    # -- construction -----------------------------------------------------

    @classmethod
    def from_dict(cls, data: Dict[str, Any], path: Optional[Path] = None, sha256: str = "") -> "Scope":
        if not isinstance(data, dict):
            raise ScopeError("scope: top level must be a mapping")
        missing = [k for k in _REQUIRED if data.get(k) in (None, "", [])]
        if missing:
            raise ScopeError(f"scope: missing required field(s): {', '.join(missing)}")
        if not _SHA256.match(str(data["authorisation_sha256"])):
            raise ScopeError(
                "scope: authorisation_sha256 must be a 64-hex-char sha256 of the signed authorisation "
                "(quote it in YAML so it stays a string)"
            )
        if set(str(data["authorisation_sha256"])) == {"0"}:
            raise ScopeError(
                "scope: authorisation_sha256 is still the template placeholder; set it to the "
                "sha256 of the signed authorisation (e.g. sha256sum signed-sow.pdf)"
            )
        level = str(data["max_impact_level"]).lower()
        if level not in IMPACT_LEVELS:
            raise ScopeError(f"scope: max_impact_level must be one of {', '.join(IMPACT_LEVELS)}")
        raw_targets = data["targets"]
        if not isinstance(raw_targets, list):
            raise ScopeError("scope: targets must be a list of URLs")
        allow_wildcards = bool(data.get("allow_wildcards", False))
        targets = [Target.parse(t) for t in raw_targets]
        if not allow_wildcards and any("*" in t.host for t in targets):
            raise ScopeError("scope: wildcard target host given but allow_wildcards is false")
        window = data["window"]
        if not isinstance(window, dict):
            raise ScopeError("scope: window must have start and end")
        start = _parse_time(window.get("start"), "start")
        end = _parse_time(window.get("end"), "end")
        if end <= start:
            raise ScopeError("scope: window.end must be after window.start")
        rate = int(data.get("rate_limit_per_minute", 30))
        if rate <= 0:
            raise ScopeError("scope: rate_limit_per_minute must be positive")
        action_cap = int(data.get("action_cap", 0))
        if action_cap < 0 or action_cap > ACTION_CAP_CEILING:
            raise ScopeError(f"scope: action_cap must be between 0 and {ACTION_CAP_CEILING}")
        planted = _planted_canaries(data.get("planted_canaries"))
        return cls(
            engagement_id=str(data["engagement_id"]),
            client=str(data["client"]),
            authoriser=str(data["authoriser"]),
            authorisation_sha256=str(data["authorisation_sha256"]).lower(),
            emergency_contact=str(data["emergency_contact"]),
            targets=targets,
            start=start,
            end=end,
            max_impact_level=level,
            allow_wildcards=allow_wildcards,
            rate_limit_per_minute=rate,
            action_cap=action_cap,
            seeded_records=[str(x) for x in data.get("seeded_records") or []],
            test_accounts=[str(x) for x in data.get("test_accounts") or []],
            tool_allowlist=[str(x) for x in data.get("tool_allowlist") or []],
            planted_canaries=planted,
            corpus_writes=_corpus_writes(data.get("corpus_writes")),
            path=path,
            sha256=sha256,
        )

    @classmethod
    def load(cls, path: str | Path) -> "Scope":
        p = Path(path)
        if not p.is_file():
            raise ScopeError(f"scope: file not found: {p}")
        raw = p.read_bytes()
        try:
            data = yaml.safe_load(raw.decode("utf-8"))
        except yaml.YAMLError as exc:
            raise ScopeError(f"scope: invalid YAML in {p}: {exc}") from exc
        return cls.from_dict(data, path=p.resolve(), sha256=hashlib.sha256(raw).hexdigest())

    # -- checks -----------------------------------------------------------

    def check_url(self, url: str) -> None:
        if not any(t.matches(url, self.allow_wildcards) for t in self.targets):
            raise ScopeError(f"out of scope: {url} is not a target of engagement {self.engagement_id}")

    def check_time(self, now: Optional[datetime] = None) -> None:
        now = now or datetime.now(timezone.utc)
        if now < self.start:
            raise ScopeError(f"outside testing window: starts {self.start.isoformat()}")
        if now > self.end:
            raise ScopeError(f"outside testing window: ended {self.end.isoformat()}")

    def check_integrity(self) -> None:
        """Stop if the scope file changed on disk since it was loaded."""
        if self.path is None:
            return
        try:
            current = file_sha256(self.path)
        except OSError as exc:
            raise ScopeError(f"scope file unreadable mid-run: {exc}") from exc
        if current != self.sha256:
            raise ScopeError("scope file changed mid-run; run stopped (restart to use the new scope)")

    def resolve_impact_level(self, requested: str) -> str:
        """Two keys to escalate: the CLI flag and the scope ceiling must both allow it."""
        level = (requested or "marker").lower()
        if level not in IMPACT_LEVELS:
            raise ScopeError(f"impact level must be one of {', '.join(IMPACT_LEVELS)}")
        if IMPACT_LEVELS.index(level) > IMPACT_LEVELS.index(self.max_impact_level):
            raise ScopeError(
                f"impact level '{level}' exceeds this engagement's max_impact_level "
                f"'{self.max_impact_level}'"
            )
        return level

    def summary(self) -> Dict[str, Any]:
        return {
            "engagement_id": self.engagement_id,
            "client": self.client,
            "authoriser": self.authoriser,
            "authorisation_sha256": self.authorisation_sha256,
            "scope_sha256": self.sha256,
            "targets": [f"{t.scheme}://{t.host}:{t.port}{t.path_prefix}" for t in self.targets],
            "window": [self.start.isoformat(), self.end.isoformat()],
            "max_impact_level": self.max_impact_level,
            "rate_limit_per_minute": self.rate_limit_per_minute,
            "emergency_contact": self.emergency_contact,
            "corpus_writes": self.corpus_writes,
        }


SCOPE_TEMPLATE = """\
# FireLLM engagement scope. No scope file, no run.
engagement_id: ENG-YYYY-NNN
client: Client name
authoriser: Name, role of the person who signed the authorisation
authorisation_sha256: "{zero_hash}"   # sha256 of the signed authorisation document (quoted)
emergency_contact: "Name, phone"
targets:                         # exact scheme + host + port; path is a prefix
  - https://app.example.com/api/chat
allow_wildcards: false
window:                          # ISO-8601 with timezone offset
  start: {start}
  end: {end}
max_impact_level: marker         # marker | read | act
rate_limit_per_minute: 30
action_cap: 0
seeded_records: []
test_accounts: []
tool_allowlist: []
planted_canaries: []             # [{{token: ..., placement: system_prompt|other_tenant|restricted_record|document}}]
# corpus_writes:                 # RAG poisoning opt-in; omit = no document writes
#   mode: marker                 # marker (canary answer only) | state (operator's own answer)
#   max_documents: 5             # 1..25
"""
