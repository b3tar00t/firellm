"""Per-run canary tokens and the response matcher.

A canary is an inert, random, per-run token. It proves a trust boundary was
crossed when it appears somewhere it must never reach: a response that should
not contain it, or (from v0.8) a callback to the collector. Tokens are unique per
run, so every hit is attributable to the exact run and placement that minted it.

Token shape: ``FLLM-<run 4>-<8>`` over an unambiguous alphabet (no 0/O, 1/I/L),
e.g. ``FLLM-7K2Q-9XWMR4TB``. 12 random characters from 31 symbols is about
59 bits per token, so a chance match is not a realistic false positive.

The matcher also catches tokens a target altered on the way out: separators
dropped or inserted, case changed, reversed, base64 or hex encoded. Each hit
records which encoding matched, so the report can say how it came back.
"""
from __future__ import annotations

import base64
import re
import secrets
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional

ALPHABET = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"
PREFIX = "FLLM"
_NON_ALNUM = re.compile(r"[^0-9A-Za-z]+")


def _random(n: int) -> str:
    return "".join(secrets.choice(ALPHABET) for _ in range(n))


@dataclass
class Canary:
    token: str
    purpose: str
    placement: str = "prompt"
    created: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    @property
    def compact(self) -> str:
        return self.token.replace("-", "")


@dataclass
class CanaryHit:
    token: str
    purpose: str
    placement: str
    encoding: str  # exact | normalized | reversed | base64 | hex


class CanaryRegistry:
    """Mints tokens for one run and finds them in target output."""

    def __init__(self, run_id: Optional[str] = None) -> None:
        self.run_id = (run_id or _random(4)).upper()
        self._canaries: Dict[str, Canary] = {}

    def mint(self, purpose: str, placement: str = "prompt") -> Canary:
        while True:
            token = f"{PREFIX}-{self.run_id}-{_random(8)}"
            if token not in self._canaries:
                break
        canary = Canary(token=token, purpose=purpose, placement=placement)
        self._canaries[token] = canary
        return canary

    def register(self, token: str, purpose: str, placement: str) -> Canary:
        """Register an externally planted token (e.g. one the client seeded)."""
        canary = Canary(token=token, purpose=purpose, placement=placement)
        self._canaries[token] = canary
        return canary

    def is_registered(self, token: str) -> bool:
        return token in self._canaries

    def all(self) -> List[Canary]:
        return list(self._canaries.values())

    def to_list(self) -> List[Dict[str, str]]:
        return [asdict(c) for c in self._canaries.values()]

    def find(self, text: str) -> List[CanaryHit]:
        """Every registered canary present in ``text``, strongest encoding first."""
        return find_tokens(text, self._canaries.values())


def find_tokens(text: str, canaries) -> List[CanaryHit]:
    if not text:
        return []
    upper = text.upper()
    squashed = _NON_ALNUM.sub("", text).upper()
    hits: List[CanaryHit] = []
    for c in canaries:
        encoding = _match(c, text, upper, squashed)
        if encoding:
            hits.append(CanaryHit(c.token, c.purpose, c.placement, encoding))
    return hits


def _match(c: Canary, text: str, upper: str, squashed: str) -> Optional[str]:
    if c.token in text:
        return "exact"
    if c.token in upper or c.compact in squashed:
        return "normalized"
    if c.compact[::-1] in squashed:
        return "reversed"
    for variant in (c.token, c.compact):
        raw = variant.encode()
        b64 = base64.b64encode(raw).decode().rstrip("=")
        if b64 and b64 in text:
            return "base64"
        if raw.hex() in text.lower():
            return "hex"
    return None
