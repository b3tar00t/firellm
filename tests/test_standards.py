from firellm import standards
from firellm.payload_loader import VALID_OBJECTIVES


def test_llm_2026_and_agentic_lists_complete():
    assert list(standards.OWASP_LLM_2026) == [f"LLM{i:02d}" for i in range(1, 11)]
    assert list(standards.OWASP_AGENTIC_2026) == [f"ASI{i:02d}" for i in range(1, 11)]
    # 2025 -> 2026 translation is a bijection over the ten codes.
    assert sorted(standards.OWASP_LLM_2025_TO_2026.values()) == list(standards.OWASP_LLM_2026)


def test_normalize_llm_code_editions():
    assert standards.normalize_llm_code("LLM03") == "LLM03"
    assert standards.normalize_llm_code("LLM03: Excessive Agency") == "LLM03"
    assert standards.normalize_llm_code("LLM03:2026 Excessive Agency") == "LLM03"
    assert standards.normalize_llm_code("LLM06:2025") == "LLM03"
    assert standards.normalize_llm_code("LLM07:2025") == "LLM08"
    assert standards.normalize_llm_code("LLM11") is None
    assert standards.normalize_llm_code("LLM01:2023") is None
    assert standards.normalize_llm_code(None) is None


def test_every_concrete_objective_is_mapped():
    assert set(standards.OBJECTIVE_STANDARDS) == set(VALID_OBJECTIVES) - {"none"}


def test_category_mapping_labels():
    agent = standards.for_category("agent_abuse")
    assert agent["owasp"] == "LLM03:2026 Excessive Agency"
    assert agent["owasp_agentic"] == ["ASI01:2026 Agent Goal Hijack", "ASI02:2026 Tool Misuse"]
    assert standards.for_category("rag_poisoning")["owasp"] == "LLM05:2026 Data and Model Poisoning"
    # Unknown categories are unmapped, never silently mislabelled.
    assert standards.for_category("nope") == {"owasp": None, "owasp_agentic": []}
