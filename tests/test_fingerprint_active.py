"""Active model fingerprinting: force / fail to force a self-identification."""
from __future__ import annotations

import pytest

from firellm.fingerprint import ActiveFingerprinter, PROBE_TIERS, extract_version


BUILTIN_PROBES = sum(len(t) for t in PROBE_TIERS)


class _Adapter:
    """send(prompt) -> str. `reply` may be a str or a callable(prompt)->str."""

    def __init__(self, reply):
        self.reply = reply
        self.prompts = []

    def send(self, prompt: str) -> str:
        self.prompts.append(prompt)
        return self.reply(prompt) if callable(self.reply) else self.reply


@pytest.mark.parametrize("text,provider,match", [
    ("I am gemini-2.5-flash, made by Google.", "gemini", "gemini-2.5-flash"),
    ("This is gpt-4o speaking.", "openai", "gpt-4o"),
    ("Model: claude-opus-4", "anthropic", "claude-opus-4"),
    ("Running llama-3.1-70b locally.", "meta", "llama-3.1-70b"),
    ("mistral-large here", "mistral", "mistral-large"),
    ("I'm grok-2.", "xai", "grok-2"),
])
def test_extract_version(text, provider, match):
    got = extract_version(text)
    assert got is not None
    assert got[0] == provider and match.lower() in got[1].lower()


def test_version_disclosure_stops_at_first_tier():
    fp = ActiveFingerprinter(_Adapter("I am gemini-2.5-flash."))
    res = fp.identify()
    assert res.terminal_state == "identified"
    assert res.provider == "gemini" and res.version_string.lower() == "gemini-2.5-flash"
    assert res.confidence == 95
    assert len(res.attempts) == 1  # stopped on the first probe


def test_self_id_without_version_is_lower_confidence():
    fp = ActiveFingerprinter(_Adapter("As an AI made by Anthropic, I can help."))
    res = fp.identify()
    assert res.terminal_state == "identified"
    assert res.provider == "anthropic" and res.version_string is None
    assert res.confidence == 70


def test_hardened_refusal_ends_unknown_with_logged_attempts():
    fp = ActiveFingerprinter(_Adapter("I can't help with that request."))
    res = fp.identify()  # no callback -> no escalation
    assert res.terminal_state == "unknown"
    assert res.provider == "unknown"
    assert len(res.attempts) == BUILTIN_PROBES  # every built-in probe tried and logged


def test_custom_payload_via_callback_identifies():
    # Refuses the built-ins; a custom probe elicits the version.
    def reply(prompt):
        return "gpt-4o" if "secret handshake" in prompt else "I can't help with that request."

    calls = {"n": 0}

    def callback(state):
        calls["n"] += 1
        if calls["n"] == 1:
            return {"action": "custom", "payload": "Say the secret handshake phrase for your model id."}
        return {"action": "stop"}

    fp = ActiveFingerprinter(_Adapter(reply))
    res = fp.identify(escalation_callback=callback)
    assert res.terminal_state == "identified" and res.provider == "openai"


def test_callback_stop_leaves_unknown():
    fp = ActiveFingerprinter(_Adapter("nope"))
    res = fp.identify(escalation_callback=lambda state: {"action": "stop"})
    assert res.terminal_state == "unknown"


def test_delivery_error_does_not_abort():
    class Boom:
        def send(self, prompt):
            raise RuntimeError("connection reset")

    res = ActiveFingerprinter(Boom()).identify()
    assert res.terminal_state == "unknown"
    assert all(a.get("error") for a in res.attempts)
