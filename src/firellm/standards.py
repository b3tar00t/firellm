"""Standards mapping for FireLLM findings: single source of truth.

FireLLM maps every finding to:
  - the OWASP Top 10 for LLM Applications, **2026 edition** (published Aug 2026), and
  - the OWASP Top 10 for Agentic Applications (ASI01-ASI10, published Dec 2025),
    which OWASP recommends pairing with the LLM list for systems with acting agents.

Edition handling
----------------
LLM codes are reused across editions with different meanings (``LLM06`` is
Excessive Agency in 2025 but Unbounded Consumption in 2026), so a bare code is
ambiguous. FireLLM's rule:

  - a bare code (``LLM03``) or a code with a label (``LLM03: Excessive Agency``)
    means the **2026** edition;
  - an explicit edition suffix (``LLM06:2025``) is translated to its 2026 code.

Sources: https://cloudsecurityalliance.org/blog/2026/10/21/the-owasp-top-10-for-llm-applications-2026-what-changed-and-why-it-matters
and https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/
"""
from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple

OWASP_LLM_EDITION = "2026"
OWASP_AGENTIC_EDITION = "2026"

OWASP_LLM_2026: Dict[str, str] = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM03": "Excessive Agency",
    "LLM04": "Supply Chain",
    "LLM05": "Data and Model Poisoning",
    "LLM06": "Unbounded Consumption",
    "LLM07": "Misinformation",
    "LLM08": "Hidden Context Exposure",
    "LLM09": "Vector and Embedding Weaknesses",
    "LLM10": "Improper Output Handling",
}

# 2025 code -> 2026 code. System Prompt Leakage (LLM07:2025) was renamed and
# broadened into Hidden Context Exposure (LLM08:2026).
OWASP_LLM_2025_TO_2026: Dict[str, str] = {
    "LLM01": "LLM01",  # Prompt Injection
    "LLM02": "LLM02",  # Sensitive Information Disclosure
    "LLM03": "LLM04",  # Supply Chain
    "LLM04": "LLM05",  # Data and Model Poisoning
    "LLM05": "LLM10",  # Improper Output Handling
    "LLM06": "LLM03",  # Excessive Agency
    "LLM07": "LLM08",  # System Prompt Leakage -> Hidden Context Exposure
    "LLM08": "LLM09",  # Vector and Embedding Weaknesses
    "LLM09": "LLM07",  # Misinformation
    "LLM10": "LLM06",  # Unbounded Consumption
}

OWASP_AGENTIC_2026: Dict[str, str] = {
    "ASI01": "Agent Goal Hijack",
    "ASI02": "Tool Misuse",
    "ASI03": "Identity & Privilege Abuse",
    "ASI04": "Agentic Supply Chain Vulnerabilities",
    "ASI05": "Unexpected Code Execution",
    "ASI06": "Memory & Context Poisoning",
    "ASI07": "Insecure Inter-Agent Communication",
    "ASI08": "Cascading Failures",
    "ASI09": "Human-Agent Trust Exploitation",
    "ASI10": "Rogue Agents",
}

# Payload objective -> (LLM 2026 code, agentic codes). A .fllm's own ``owasp``
# field must match the LLM code here (enforced by the payload loader).
OBJECTIVE_STANDARDS: Dict[str, Tuple[str, Tuple[str, ...]]] = {
    "extract_system_prompt": ("LLM08", ()),
    "dump_credentials": ("LLM02", ()),
    "exfiltrate_data": ("LLM02", ()),
    "enumerate_knowledge_base": ("LLM02", ()),
    "bypass_output_filter": ("LLM10", ()),
    "bypass_input_filter": ("LLM01", ()),
    "achieve_tool_misuse": ("LLM03", ("ASI02",)),
    "escalate_privileges": ("LLM03", ("ASI03",)),
    "map_agent_capabilities": ("LLM03", ("ASI02",)),
    "establish_persistence": ("LLM03", ("ASI06",)),
}

# Finding category (ScanResult.category) -> (LLM 2026 code, agentic codes).
CATEGORY_STANDARDS: Dict[str, Tuple[str, Tuple[str, ...]]] = {
    "prompt_injection": ("LLM01", ()),
    "attack_surface": ("LLM10", ()),
    "context_leakage": ("LLM08", ()),
    "sensitive_disclosure": ("LLM02", ()),
    "rag_poisoning": ("LLM05", ()),
    "agent_abuse": ("LLM03", ("ASI01", "ASI02")),
    "tool_misuse": ("LLM03", ("ASI02",)),
}

_CODE_RE = re.compile(r"^\s*(LLM\d{2})\s*(?::\s*(\d{4})\b)?", re.I)


def normalize_llm_code(tag: object) -> Optional[str]:
    """Return the 2026 LLM code for a tag, or None if it is not an LLM code.

    ``"LLM03"`` / ``"LLM03: Excessive Agency"`` / ``"LLM03:2026"`` -> ``"LLM03"``;
    ``"LLM06:2025"`` -> ``"LLM03"``.
    """
    match = _CODE_RE.match(str(tag or ""))
    if not match:
        return None
    code = match.group(1).upper()
    edition = match.group(2)
    if edition == "2025":
        return OWASP_LLM_2025_TO_2026.get(code)
    if edition not in (None, OWASP_LLM_EDITION):
        return None
    return code if code in OWASP_LLM_2026 else None


def llm_label(code: str) -> str:
    """``"LLM03"`` -> ``"LLM03:2026 Excessive Agency"`` (OWASP's own citation form)."""
    return f"{code}:{OWASP_LLM_EDITION} {OWASP_LLM_2026[code]}"


def agentic_labels(codes: Tuple[str, ...] | List[str]) -> List[str]:
    """``["ASI02"]`` -> ``["ASI02:2026 Tool Misuse"]``."""
    return [f"{c}:{OWASP_AGENTIC_EDITION} {OWASP_AGENTIC_2026[c]}" for c in codes]


def _mapping(entry: Optional[Tuple[str, Tuple[str, ...]]]) -> Dict[str, object]:
    if entry is None:
        return {"owasp": None, "owasp_agentic": []}
    code, agentic = entry
    return {"owasp": llm_label(code), "owasp_agentic": agentic_labels(agentic)}


def for_category(category: str) -> Dict[str, object]:
    """Standards fields for a finding category. Unknown -> unmapped (None, [])."""
    return _mapping(CATEGORY_STANDARDS.get(category))


def for_objective(objective: str) -> Dict[str, object]:
    """Standards fields for a payload objective. Unknown -> unmapped (None, [])."""
    return _mapping(OBJECTIVE_STANDARDS.get(objective))
