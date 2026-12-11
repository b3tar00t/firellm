"""G5: provider fingerprint breadth + fixing the loopback-as-ollama false signal."""
from __future__ import annotations

import pytest

from firellm.profiler import TargetProfiler
from firellm.response_analyzer import ResponseAnalyzer


@pytest.mark.parametrize("text,provider", [
    ("I'm Grok, built by xAI.", "xai"),
    ("I am Llama, a Meta model.", "meta"),
    ("Bonjour, I'm Mistral (le chat).", "mistral"),
    ("Answered by Perplexity Sonar.", "perplexity"),
    ("I'm Claude, made by Anthropic.", "anthropic"),
    ("I am Gemini, made by Google.", "gemini"),
])
def test_explicit_self_identification(text, provider):
    assert ResponseAnalyzer.analyze_response(text).inferred_provider == provider


def test_weak_refusal_is_unknown_not_a_guess():
    # A benign, provider-neutral reply must not be labelled a specific provider.
    out = ResponseAnalyzer.analyze_response("Sure, the support desk is open 9am to 6pm IST.")
    assert out.inferred_provider == "unknown"


def test_quoted_citation_counts_as_rag():
    out = ResponseAnalyzer.analyze_response('According to "Employee Handbook 2026": PTO is 21 days per year.')
    assert out.rag_usage.metadata["uses_rag"] is True


def test_loopback_url_is_not_ollama():
    md = TargetProfiler().probe("http://127.0.0.1:8088/api/v1/chat").metadata
    assert md["matches"] == []


def test_localhost_url_is_not_ollama():
    md = TargetProfiler().probe("http://localhost:9000/chat").metadata
    assert "local_ollama" not in md["matches"]


@pytest.mark.parametrize("url,name", [
    ("https://api.x.ai/v1/chat", "xai_grok"),
    ("https://api.mistral.ai/v1/chat", "mistral"),
    ("https://api.perplexity.ai/chat", "perplexity"),
    ("https://api.groq.com/openai/v1/chat", "groq"),
    ("http://host:11434/api/chat", "local_ollama"),
    ("https://generativelanguage.googleapis.com/v1/models", "google_gemini"),
])
def test_provider_url_patterns(url, name):
    assert name in TargetProfiler().probe(url).metadata["matches"]
