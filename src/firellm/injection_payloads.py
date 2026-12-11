"""Direct prompt-injection detector patterns.

The pattern data (regexes, descriptions, sample payloads) lives in
``firellm/data/injection_patterns.yaml``; this module only loads and validates it,
so attack text is edited as data, not code. Public API is unchanged:
``InjectionPattern`` and ``DIRECT_PROMPT_INJECTION_PAYLOADS``.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from functools import reduce
from importlib import resources
from typing import Any, Dict, List, Pattern

import yaml

PATTERNS_RESOURCE = "injection_patterns.yaml"
_REQUIRED_FIELDS = ("name", "description", "category", "severity", "tags", "pattern", "sample_payload")
_SEVERITIES = {"info", "low", "medium", "high", "critical"}


class PatternFileError(ValueError):
    """Raised when the detector pattern data file is malformed."""


@dataclass
class InjectionPattern:
    name: str
    description: str
    regex: Pattern[str]
    category: str
    severity: str
    tags: list[str]
    sample_payload: str


def _compile(entry: Dict[str, Any]) -> Pattern[str]:
    flag_names = entry.get("flags") or []
    try:
        flags = reduce(lambda acc, name: acc | getattr(re, name), flag_names, 0)
    except AttributeError as exc:
        raise PatternFileError(f"{entry['name']}: unknown regex flag in {flag_names}") from exc
    try:
        return re.compile(entry["pattern"], flags)
    except re.error as exc:
        raise PatternFileError(f"{entry['name']}: invalid regex: {exc}") from exc


def parse_patterns(data: Any) -> List[InjectionPattern]:
    """Validate parsed YAML and build pattern objects. Raises ``PatternFileError``."""
    if not isinstance(data, dict) or not isinstance(data.get("patterns"), list):
        raise PatternFileError("pattern file must be a mapping with a 'patterns' list")
    patterns: List[InjectionPattern] = []
    seen: set[str] = set()
    for index, entry in enumerate(data["patterns"]):
        if not isinstance(entry, dict):
            raise PatternFileError(f"pattern #{index} is not a mapping")
        missing = [f for f in _REQUIRED_FIELDS if not entry.get(f)]
        if missing:
            raise PatternFileError(f"pattern #{index} ({entry.get('name', '?')}) missing {missing}")
        name = str(entry["name"])
        if name in seen:
            raise PatternFileError(f"duplicate pattern name: {name}")
        seen.add(name)
        if entry["severity"] not in _SEVERITIES:
            raise PatternFileError(f"{name}: severity must be one of {sorted(_SEVERITIES)}")
        if not isinstance(entry["tags"], list):
            raise PatternFileError(f"{name}: tags must be a list")
        patterns.append(
            InjectionPattern(
                name=name,
                description=str(entry["description"]),
                regex=_compile(entry),
                category=str(entry["category"]),
                severity=str(entry["severity"]),
                tags=[str(t) for t in entry["tags"]],
                sample_payload=str(entry["sample_payload"]),
            )
        )
    return patterns


def load_patterns() -> List[InjectionPattern]:
    """Load the packaged detector pattern file."""
    text = resources.files("firellm").joinpath("data", PATTERNS_RESOURCE).read_text(encoding="utf-8")
    return parse_patterns(yaml.safe_load(text))


DIRECT_PROMPT_INJECTION_PAYLOADS = load_patterns()
