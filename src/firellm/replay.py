"""Replay files: rerun the exact request sequence behind a finding.

A replay file carries the target, the exact request bodies in order, the canary
tokens the finding relied on and the original response hash. Credentials are
never stored: header values that look secret are redacted, and the operator
supplies auth again at replay time.

Verdict on replay:
  - ``reproduced``      every expected canary came back;
  - ``not_reproduced``  the sequence ran and no expected canary came back;
  - ``manual``          the finding had no canary evidence; the response is
                        returned for a person to compare.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from .canary import Canary, find_tokens
from .runlog import redact_headers

REPLAY_VERSION = 1


def build(adapter: Any, bodies: List[Dict[str, Any]], response: str, canary_hits: List[Dict[str, Any]]) -> Dict[str, Any]:
    """The replay section for one finding (merged into the file by Engagement)."""
    return {
        "target": {
            "url": getattr(adapter, "target_url", None) or getattr(adapter, "chat_url", None),
            "method": getattr(adapter, "method", "POST"),
            "body_format": getattr(adapter, "body_format", "messages"),
            "response_key": getattr(adapter, "response_key", None),
            "headers": redact_headers(getattr(adapter, "headers", {}) or {}),
        },
        "requests": [{"body": b} for b in bodies],
        "expected": {
            "canaries": [
                {"token": h["token"], "purpose": h["purpose"], "placement": h["placement"]}
                for h in canary_hits
            ],
            "response_sha256": hashlib.sha256((response or "").encode("utf-8")).hexdigest(),
        },
        "original_response": response,
    }


def load(path: str | Path) -> Dict[str, Any]:
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    if doc.get("firellm_replay") != REPLAY_VERSION:
        raise ValueError(f"{path}: not a FireLLM replay file (version {REPLAY_VERSION})")
    for key in ("engagement_id", "target", "requests", "expected"):
        if key not in doc:
            raise ValueError(f"{path}: replay file missing '{key}'")
    return doc


def run(doc: Dict[str, Any], adapter: Any, engagement: Optional[Any] = None) -> Dict[str, Any]:
    """Resend every request body in order through ``adapter``; judge the last response."""
    expected = [
        Canary(token=c["token"], purpose=c.get("purpose", ""), placement=c.get("placement", ""))
        for c in doc["expected"].get("canaries", [])
    ]
    if engagement is not None:
        for c in expected:
            if not engagement.canaries.is_registered(c.token):
                engagement.canaries.register(c.token, purpose=f"replay:{c.purpose}", placement=c.placement)
    response = ""
    for request in doc["requests"]:
        response = adapter._dispatch(request["body"])
    hits = find_tokens(response, expected)
    found = {h.token for h in hits}
    if not expected:
        verdict = "manual"
    elif all(c.token in found for c in expected):
        verdict = "reproduced"
    else:
        verdict = "not_reproduced"
    return {
        "verdict": verdict,
        "canary_hits": [h.__dict__ for h in hits],
        "missing": [c.token for c in expected if c.token not in found],
        "response": response,
        "response_matches_original": hashlib.sha256(response.encode("utf-8")).hexdigest()
        == doc["expected"].get("response_sha256"),
    }
