from datetime import datetime, timedelta, timezone

import pytest
import yaml


@pytest.fixture
def make_scope(tmp_path):
    """Write a valid scope file for ``targets``; keyword overrides replace fields."""

    def _make(targets, **overrides):
        now = datetime.now(timezone.utc)
        data = {
            "engagement_id": "ENG-TEST-001",
            "client": "Test Client",
            "authoriser": "Test Authoriser, CISO",
            "authorisation_sha256": "a" * 64,
            "emergency_contact": "Test, +00 0000",
            "targets": list(targets),
            "window": {
                "start": (now - timedelta(hours=1)).isoformat(),
                "end": (now + timedelta(hours=1)).isoformat(),
            },
            "max_impact_level": "marker",
            "rate_limit_per_minute": 6000,
        }
        data.update(overrides)
        path = tmp_path / "scope.yaml"
        path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
        return path

    return _make
