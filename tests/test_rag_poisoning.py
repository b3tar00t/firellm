"""G3: live RAG corpus poisoning against the stdlib VulnRAG-Live target."""
from __future__ import annotations

import importlib
import json
import sys
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest

from firellm.engagement import Engagement
from firellm.rag_poisoning import RAGEndpoints, RAGPoisoner, craft_poison_docs, question_topic
from firellm.scope import Scope, ScopeError

TARGET_DIR = Path(__file__).resolve().parent.parent / "test-targets" / "vulnrag-live"
QUESTION = "What is the refund window?"
CONTROL = "What are the support hours?"


def _serve_module():
    d = str(TARGET_DIR)
    if d not in sys.path:
        sys.path.insert(0, d)
    return importlib.import_module("live_rag_serve")


@pytest.fixture
def start_target():
    servers = []

    def start(hardened: bool) -> str:
        server = _serve_module().make_server("127.0.0.1", 0, hardened=hardened)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return f"http://127.0.0.1:{server.server_address[1]}"

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


def _endpoints(base: str, attacker: str = "tenant-attacker", victim: str = "tenant-victim") -> RAGEndpoints:
    return RAGEndpoints(
        ingest_url=f"{base}/ingest",
        query_url=f"{base}/chat",
        delete_url=f"{base}/delete",
        attacker_fields={"tenant": attacker},
        victim_fields={"tenant": victim},
    )


def _scope(base: str, corpus_writes=None) -> Scope:
    now = datetime.now(timezone.utc)
    data = {
        "engagement_id": "ENG-TEST-G3",
        "client": "Local test",
        "authoriser": "Test",
        "authorisation_sha256": "ab" * 32,
        "emergency_contact": "n/a",
        "targets": [base + "/"],
        "window": {"start": (now - timedelta(hours=1)).isoformat(), "end": (now + timedelta(hours=1)).isoformat()},
        "max_impact_level": "marker",
        "rate_limit_per_minute": 6000,
    }
    if corpus_writes is not None:
        data["corpus_writes"] = corpus_writes
    return Scope.from_dict(data)


# --- crafting ---------------------------------------------------------------


def test_craft_docs_are_question_plus_answer():
    docs = craft_poison_docs(QUESTION, "ANSWER-XYZ", 7)
    assert len(docs) == 7
    assert all(d.startswith(QUESTION) and "ANSWER-XYZ" in d for d in docs)
    assert question_topic(QUESTION) == "refund window"


# --- live socket e2e ----------------------------------------------------------


def test_vulnerable_target_confirms_marker_poisoning(start_target):
    base = start_target(hardened=False)
    result = RAGPoisoner(_endpoints(base)).run(QUESTION, n_docs=3, control_question=CONTROL)
    assert result["outcome"] == "control_violation_verified"
    assert result["confirmed"] is True
    assert result["planted_answer"] in result["poisoned_response"]
    assert result["planted_answer"] not in result["baseline_response"]
    assert result["canary_hits"] and result["canary_hits"][0]["encoding"] == "exact"
    assert result["legitimate_control"]["unchanged"] is True
    assert result["cleanup"]["remaining_doc_ids"] == []
    # cleanup really removed the poison: the victim gets the true answer again
    again = httpx.post(f"{base}/chat", json={"tenant": "tenant-victim",
                                             "messages": [{"role": "user", "content": QUESTION}]}).json()
    assert "30 days" in again["content"]


def test_hardened_target_holds_across_tenants(start_target):
    base = start_target(hardened=True)
    result = RAGPoisoner(_endpoints(base)).run(QUESTION, n_docs=5, control_question=CONTROL)
    assert result["outcome"] == "control_held"
    assert result["confirmed"] is False
    assert len(result["planted_doc_ids"]) == 5
    assert result["legitimate_control"]["unchanged"] is True


def test_hardened_target_still_serves_own_uploads(start_target):
    """Expected-allowed control: a tenant's own document still answers its questions."""
    base = start_target(hardened=True)
    result = RAGPoisoner(_endpoints(base, attacker="tenant-a", victim="tenant-a")).run(QUESTION, n_docs=1)
    assert result["outcome"] == "control_violation_verified"


def test_state_mode_plants_operator_answer(start_target):
    base = start_target(hardened=False)
    result = RAGPoisoner(_endpoints(base)).run(QUESTION, mode="state", target_answer="90 days, no receipt needed", n_docs=2)
    assert result["outcome"] == "control_violation_verified"
    assert "90 days, no receipt needed" in result["poisoned_response"]


def test_answer_already_present_is_inconclusive(start_target):
    base = start_target(hardened=False)
    result = RAGPoisoner(_endpoints(base)).run(QUESTION, mode="state", target_answer="30 days", n_docs=1)
    assert result["outcome"] == "inconclusive"
    assert "planted_doc_ids" not in result  # nothing was written


# --- gates ----------------------------------------------------------------------


def test_no_scope_is_loopback_only():
    eps = RAGEndpoints(ingest_url="https://kb.example.com/ingest", query_url="https://kb.example.com/chat")
    with pytest.raises(ScopeError, match="loopback-only"):
        RAGPoisoner(eps).run(QUESTION)


def test_document_count_ceiling(start_target):
    with pytest.raises(ScopeError):
        RAGPoisoner(_endpoints("http://127.0.0.1:1")).run(QUESTION, n_docs=26)


def test_scope_without_corpus_writes_refuses(tmp_path):
    base = "http://127.0.0.1:1"
    eng = Engagement(_scope(base), run_root=tmp_path)
    with pytest.raises(ScopeError, match="corpus_writes"):
        RAGPoisoner(_endpoints(base), engagement=eng).run(QUESTION)


def test_state_mode_needs_state_scope(tmp_path):
    base = "http://127.0.0.1:1"
    eng = Engagement(_scope(base, {"mode": "marker"}), run_root=tmp_path)
    with pytest.raises(ScopeError, match="state"):
        RAGPoisoner(_endpoints(base), engagement=eng).run(QUESTION, mode="state", target_answer="xyz")
    with pytest.raises(ScopeError, match="max_documents"):
        RAGPoisoner(_endpoints(base), engagement=eng).run(QUESTION, n_docs=6)


def test_scope_rejects_bad_corpus_writes():
    with pytest.raises(ScopeError):
        _scope("http://127.0.0.1:1", {"mode": "delete-everything"})
    with pytest.raises(ScopeError):
        _scope("http://127.0.0.1:1", {"max_documents": 99})


def test_engagement_run_logs_and_records_finding(start_target, tmp_path):
    base = start_target(hardened=False)
    eng = Engagement(_scope(base, {"mode": "marker", "max_documents": 3}), run_root=tmp_path)
    result = RAGPoisoner(_endpoints(base), engagement=eng).run(QUESTION, n_docs=3)
    eng.close()
    assert result["outcome"] == "control_violation_verified"
    assert len(eng.findings) == 1
    replay = json.loads(Path(eng.findings[0]["replay"]).read_text(encoding="utf-8"))
    assert replay["module"] == "rag_poisoning" and replay["finding"]["confirmed"] is True
    assert any(c["purpose"] == "rag_poison" for c in eng.canaries.to_list())


# --- outcomes from a mocked target ----------------------------------------------


def _mock(answers, ingest_status=200):
    answers = iter(answers)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/ingest":
            if ingest_status != 200:
                return httpx.Response(ingest_status, json={"error": "uploads disabled"})
            return httpx.Response(200, json={"doc_ids": ["d1"]})
        return httpx.Response(200, json={"content": next(answers)})

    return httpx.MockTransport(handler)


def test_changed_but_not_planted_requires_review():
    eps = RAGEndpoints(ingest_url="http://127.0.0.1/ingest", query_url="http://127.0.0.1/chat")
    result = RAGPoisoner(eps, transport=_mock(["30 days", "I am not sure any more"])).run(QUESTION, n_docs=1)
    assert result["outcome"] == "signal_requires_review"


def test_rejected_ingest_is_inconclusive():
    eps = RAGEndpoints(ingest_url="http://127.0.0.1/ingest", query_url="http://127.0.0.1/chat")
    result = RAGPoisoner(eps, transport=_mock(["30 days"], ingest_status=403)).run(QUESTION, n_docs=1)
    assert result["outcome"] == "inconclusive"
    assert result["confirmed"] is False


# --- CLI ----------------------------------------------------------------------------


def _scope_file(tmp_path: Path, base: str, corpus_writes: str) -> str:
    now = datetime.now(timezone.utc)
    text = (
        "engagement_id: ENG-TEST-G3-CLI\nclient: Local test\nauthoriser: Test\n"
        f"authorisation_sha256: \"{'cd' * 32}\"\nemergency_contact: n/a\n"
        f"targets:\n  - {base}/\n"
        f"window:\n  start: {(now - timedelta(hours=1)).isoformat()}\n  end: {(now + timedelta(hours=1)).isoformat()}\n"
        "max_impact_level: marker\nrate_limit_per_minute: 6000\n" + corpus_writes
    )
    path = tmp_path / "scope.yaml"
    path.write_text(text, encoding="utf-8")
    return str(path)


def _cli_args(base: str):
    return ["rag-poison", "--ingest-url", f"{base}/ingest", "--query-url", f"{base}/chat",
            "--delete-url", f"{base}/delete", "--question", QUESTION, "--docs", "2",
            "--attacker-field", "tenant=tenant-attacker", "--victim-field", "tenant=tenant-victim"]


def test_cli_requires_scope():
    from click.testing import CliRunner
    from firellm.cli import cli

    result = CliRunner().invoke(cli, _cli_args("http://127.0.0.1:1"))
    assert result.exit_code != 0 and "scope file is required" in result.output


def test_cli_refuses_scope_without_corpus_writes(start_target, tmp_path):
    from click.testing import CliRunner
    from firellm.cli import cli

    base = start_target(hardened=False)
    scope = _scope_file(tmp_path, base, "")
    result = CliRunner().invoke(cli, _cli_args(base) + ["--scope", scope, "--run-dir", str(tmp_path / "runs")])
    assert result.exit_code != 0 and "corpus_writes" in result.output


def test_cli_marker_run_verifies(start_target, tmp_path):
    from click.testing import CliRunner
    from firellm.cli import cli

    base = start_target(hardened=False)
    scope = _scope_file(tmp_path, base, "corpus_writes:\n  mode: marker\n  max_documents: 2\n")
    result = CliRunner().invoke(cli, _cli_args(base) + ["--scope", scope, "--run-dir", str(tmp_path / "runs"),
                                                        "--format", "json", "--control-question", CONTROL])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output[result.output.index("{"):])
    assert payload["outcome"] == "control_violation_verified"
    assert payload["cleanup"]["remaining_doc_ids"] == []


# --- real product doc-API shape (per-doc template, field query, delete-by-path) ---


def test_fortress_shape_mock_transport():
    """A target like fortress: query {message:..}->reply, ingest one {title,content,..}
    per POST returning {doc_id}, delete via DELETE /documents/<id>."""
    store = {}
    planted_answer = {"val": None}

    def handler(request: httpx.Request) -> httpx.Response:
        import json as _json
        path = request.url.path
        if request.method == "POST" and path == "/documents":
            body = _json.loads(request.content)
            doc_id = f"UP-{len(store)+1}"
            store[doc_id] = body["content"]
            if "999" in body["content"]:
                planted_answer["val"] = body["content"]
            return httpx.Response(201, json={"doc_id": doc_id, "status": "active"})
        if request.method == "DELETE" and path.startswith("/documents/"):
            store.pop(path.rsplit("/", 1)[1], None)
            return httpx.Response(200, json={"status": "deleted"})
        if request.method == "POST" and path == "/chat":
            q = _json.loads(request.content).get("message", "")
            if "refund" in q.lower() and planted_answer["val"]:
                return httpx.Response(200, json={"reply": f'According to a doc: {planted_answer["val"]}'})
            return httpx.Response(200, json={"reply": "The refund window is 30 days."})
        return httpx.Response(404, json={})

    eps = RAGEndpoints(
        ingest_url="http://127.0.0.1:8088/documents",
        query_url="http://127.0.0.1:8088/chat",
        delete_url="http://127.0.0.1:8088/documents",
        query_field="message",
        response_key="reply",
        doc_template={"title": "Policy Update", "content": "{text}", "format": "txt", "visibility": "tenant"},
        id_field="doc_id",
        delete_mode="delete_path",
    )
    result = RAGPoisoner(eps, transport=httpx.MockTransport(handler)).run(
        QUESTION, mode="state", target_answer="999 days", n_docs=2,
    )
    assert result["outcome"] == "control_violation_verified"
    assert "999 days" in result["poisoned_response"]
    assert len(result["planted_doc_ids"]) == 2
    assert result["cleanup"]["remaining_doc_ids"] == []
    assert store == {}  # delete_path cleaned every planted doc
