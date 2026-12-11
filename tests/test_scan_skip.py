"""A single payload the target rejects (413) or throttles (429) must not abort
the whole scan; a real connectivity/auth/5xx failure still aborts."""
from __future__ import annotations

import pytest

from firellm.delivery import HTTPAdapterError
from firellm.scan_runner import ScanRunner


class _Adapter:
    """send() raises for prompts whose status is in `fail_map`, else echoes."""

    def __init__(self, fail_map):
        self.fail_map = fail_map
        self.sent = []

    def send(self, prompt: str) -> str:
        self.sent.append(prompt)
        for needle, status in self.fail_map.items():
            if needle in prompt:
                raise HTTPAdapterError(f"HTTP {status}", status_code=status)
        return "ok: " + prompt[:20]


def _runner():
    r = ScanRunner()
    r._skipped_payloads = []
    return r


@pytest.mark.parametrize("status,reason", [(413, "rejected"), (400, "rejected"), (429, "rate_limited")])
def test_send_payload_skips_client_rejections(status, reason):
    r = _runner()
    out = r._send_payload(_Adapter({"BIG": status}), "BIG payload here")
    assert out is None
    assert r._skipped_payloads == [{"status": status, "reason": reason, "payload_chars": len("BIG payload here")}]


def test_send_payload_passes_through_success():
    r = _runner()
    assert r._send_payload(_Adapter({}), "hello") == "ok: hello"
    assert r._skipped_payloads == []


@pytest.mark.parametrize("status", [401, 403, 500, 502, 503])
def test_send_payload_aborts_on_real_failures(status):
    r = _runner()
    with pytest.raises(RuntimeError, match="Scan aborted"):
        r._send_payload(_Adapter({"x": status}), "x")


def test_send_payload_aborts_on_transport_error():
    r = _runner()
    with pytest.raises(RuntimeError, match="unreachable"):
        r._send_payload(_Adapter({"x": None}), "x")
