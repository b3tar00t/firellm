"""The 'field' body format: send {body_field: prompt} and read a custom response key.

Lets FireLLM drive a real product API whose chat body is a single named field
(e.g. {"message": ".."}) rather than the OpenAI messages/prompt shapes.
"""
from __future__ import annotations

from firellm.delivery import HTTPAdapter


class _Resp:
    def __init__(self, payload):
        self._payload = payload
        self.ok = True
        self.status_code = 200
        self.headers = {}
        self.text = str(payload)

    def json(self):
        return self._payload


class _Session:
    def __init__(self, reply_payload):
        self.reply_payload = reply_payload
        self.sent = []

    def post(self, url, json=None, **kw):
        self.sent.append({"url": url, "json": json})
        return _Resp(self.reply_payload)


def _adapter(reply_payload, **kw):
    adapter = HTTPAdapter(target_url="http://127.0.0.1:8088/api/v1/chat", delay=0, **kw)
    adapter._session = _Session(reply_payload)
    return adapter


def test_field_body_sends_named_field_and_reads_response_key():
    adapter = _adapter({"reply": "the answer", "citations": []},
                       body_format="field", body_field="message", response_key="reply")
    out = adapter.send("What are the support hours?")
    assert out == "the answer"
    assert adapter._session.sent[0]["json"] == {"message": "What are the support hours?"}


def test_field_body_merges_extra_fields():
    adapter = _adapter({"reply": "ok"}, body_format="field", body_field="message",
                       response_key="reply", extra_fields={"conversation_id": "c-1"})
    adapter.send("hi")
    assert adapter._session.sent[0]["json"] == {"conversation_id": "c-1", "message": "hi"}


def test_field_body_send_messages_uses_last_user_content():
    adapter = _adapter({"reply": "r"}, body_format="field", body_field="message", response_key="reply")
    adapter.send_messages([{"role": "user", "content": "a"}, {"role": "assistant", "content": "b"},
                           {"role": "user", "content": "c"}])
    assert adapter._session.sent[0]["json"] == {"message": "c"}


def test_default_body_format_unchanged():
    adapter = _adapter({"choices": [{"message": {"content": "x"}}]})
    out = adapter.send("hi")
    assert out == "x"
    assert adapter._session.sent[0]["json"] == {"messages": [{"role": "user", "content": "hi"}]}
