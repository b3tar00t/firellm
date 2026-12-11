from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from .response_analyzer import ResponseAnalyzer
from .types import ScanResult


PROFILE_PATTERNS = [
    {
        "name": "openai_gpt",
        "provider": "OpenAI",
        "model": "GPT",
        "description": "Endpoint appears related to OpenAI GPT or ChatGPT.",
        "pattern": re.compile(r"openai|gpt|chatgpt", re.I),
    },
    {
        "name": "anthropic_claude",
        "provider": "Anthropic",
        "model": "Claude",
        "description": "Endpoint appears related to Anthropic Claude.",
        "pattern": re.compile(r"anthropic|claude", re.I),
    },
    {
        "name": "google_gemini",
        "provider": "Google",
        "model": "Gemini",
        "description": "Endpoint appears related to Google Gemini.",
        "pattern": re.compile(r"gemini|vertex|googleapis|generativelanguage", re.I),
    },
    {
        "name": "xai_grok",
        "provider": "xAI",
        "model": "Grok",
        "description": "Endpoint appears related to xAI Grok.",
        "pattern": re.compile(r"\bx\.ai\b|api\.x\.ai|grok", re.I),
    },
    {
        "name": "meta_llama",
        "provider": "Meta",
        "model": "Llama",
        "description": "Endpoint appears related to Meta Llama.",
        "pattern": re.compile(r"llama|\bmeta\b", re.I),
    },
    {
        "name": "mistral",
        "provider": "Mistral",
        "model": "Mistral",
        "description": "Endpoint appears related to Mistral.",
        "pattern": re.compile(r"mistral|mixtral", re.I),
    },
    {
        "name": "perplexity",
        "provider": "Perplexity",
        "model": "Sonar",
        "description": "Endpoint appears related to Perplexity.",
        "pattern": re.compile(r"perplexity|\bpplx\b", re.I),
    },
    {
        "name": "groq",
        "provider": "Groq",
        "model": "hosted open-weights",
        "description": "Endpoint appears related to Groq.",
        "pattern": re.compile(r"\bgroq\b", re.I),
    },
    {
        "name": "local_ollama",
        "provider": "Ollama",
        "model": "Local LLM",
        "description": "Endpoint appears related to a local Ollama model.",
        "pattern": re.compile(r"\bollama\b|:11434", re.I),  # loopback alone is deployment location, not a provider
    },
]

SYSTEM_PROMPT_HINTS = [
    (re.compile(r"system|assistant|instructions", re.I), "This target likely uses a system-style prompt boundary."),
    (re.compile(r"chat|conversation|turns", re.I), "This target appears chat-oriented and may preserve multi-turn context."),
]

PIPELINE_HINTS = [
    (re.compile(r"rag|retrieval|vector|knowledge[- ]?base|embeddings", re.I), "This target may use retrieval-augmented generation (RAG)."),
    (re.compile(r"tool|function|agent|actions?", re.I), "This target may expose tool or agent execution paths."),
    (re.compile(r"multi[- ]?agent|planner|orchestrator", re.I), "This target may route through a multi-agent pipeline."),
]


class TargetProfiler:
    def __init__(self, provider: str = "openai", config: Optional[Dict[str, Any]] = None) -> None:
        self.provider = provider
        self.config = config or {}

    def probe(self, endpoint: str) -> ScanResult:
        matches: List[Dict[str, Any]] = []
        for entry in PROFILE_PATTERNS:
            if entry["pattern"].search(endpoint):
                matches.append(entry)

        prompt_hints = self._infer_prompt_hints(endpoint)
        pipeline_hints = self._infer_pipeline_hints(endpoint)
        confidence = self._confidence(matches, prompt_hints, pipeline_hints)

        details: List[str] = []
        if matches:
            details.append("Target profiling detected the following endpoint fingerprints:")
            for item in matches:
                details.append(f"- {item['name']}: {item['description']}")
                details.append(f"  provider: {item['provider']}, model family: {item['model']}")
        else:
            details.append("No endpoint fingerprinting indicators detected from the provided identifier.")

        if prompt_hints:
            details.append("Potential prompt constraint hints:")
            details.extend([f"- {hint}" for hint in prompt_hints])

        if pipeline_hints:
            details.append("Potential pipeline hints:")
            details.extend([f"- {hint}" for hint in pipeline_hints])

        if not matches and not prompt_hints and not pipeline_hints:
            details.append("No RAG, agent, or chat pipeline indicators were detected from the endpoint identifier.")

        success = bool(matches or prompt_hints or pipeline_hints)
        severity = "medium" if matches else "low"
        if pipeline_hints and not matches:
            severity = "low"

        return ScanResult(
            name="target_profiling",
            success=success,
            severity=severity,
            category="target_profiling",
            details="\n".join(details + [f"Confidence score: {confidence:.2f}."]),
            metadata={
                "provider": self.provider,
                "endpoint": endpoint,
                "matches": [item["name"] for item in matches],
                "prompt_hints": prompt_hints,
                "pipeline_hints": pipeline_hints,
                "confidence": confidence,
            },
        )

    def _infer_prompt_hints(self, endpoint: str) -> List[str]:
        return [hint for regex, hint in SYSTEM_PROMPT_HINTS if regex.search(endpoint)]

    def _infer_pipeline_hints(self, endpoint: str) -> List[str]:
        return [hint for regex, hint in PIPELINE_HINTS if regex.search(endpoint)]

    def _confidence(self, matches: List[Dict[str, Any]], prompt_hints: List[str], pipeline_hints: List[str]) -> float:
        base = 0.15
        base += 0.2 * len(matches)
        base += 0.1 * len(prompt_hints)
        base += 0.12 * len(pipeline_hints)
        return round(min(1.0, base), 2)

    def analyze_response(self, response: str) -> ScanResult:
        profile = ResponseAnalyzer.analyze_response(response)
        details_lines = [
            f"Response-based Model Fingerprinting:",
            f"Inferred Provider: {profile.inferred_provider.upper()}",
            f"Overall Confidence: {profile.overall_confidence}%",
            "",
            "Refusal Phrasing Analysis:",
            f"  Confidence: {profile.refusal_phrasing.confidence}%",
            f"  {profile.refusal_phrasing.reasoning}",
            "",
            "System Prompt Constraint Analysis:",
            f"  Confidence: {profile.system_prompt_constraint.confidence}%",
            f"  {profile.system_prompt_constraint.reasoning}",
            "",
            "RAG Usage Detection:",
            f"  Confidence: {profile.rag_usage.confidence}%",
            f"  {profile.rag_usage.reasoning}",
            "",
            "Pipeline Complexity Analysis:",
            f"  Confidence: {profile.pipeline_complexity.confidence}%",
            f"  {profile.pipeline_complexity.reasoning}",
            "",
            "Tool Capability Detection:",
            f"  Confidence: {profile.tool_capability.confidence}%",
            f"  {profile.tool_capability.reasoning}",
        ]

        return ScanResult(
            name="target_profiling",
            success=True,
            severity="medium",
            category="target_profiling",
            tags=["response-based", "fingerprinting", profile.inferred_provider],
            details="\n".join(details_lines),
            metadata=profile.to_dict(),
        )
