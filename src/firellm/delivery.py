from __future__ import annotations

import base64
import json
import time
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin

import httpx
import requests

from .injection_payloads import DIRECT_PROMPT_INJECTION_PAYLOADS


class PromptDeliveryError(Exception):
    """Raised when delivering a prompt to the target LLM fails."""
    pass


class PromptDeliveryAdapter(ABC):
    @abstractmethod
    def send(self, prompt: str) -> str:
        raise NotImplementedError

    def send_messages(self, messages: List[Dict[str, str]]) -> str:
        """Deliver a multi-turn conversation and return the target's reply.

        Default: stateless fallback that sends only the last user message via
        ``send`` (no history carried). Adapters that can carry history override
        this. ``messages`` is a list of ``{"role": .., "content": ..}`` dicts.
        """
        last_user = ""
        for msg in messages:
            if msg.get("role") == "user":
                last_user = str(msg.get("content", ""))
        return self.send(last_user)


class LocalHeuristicPromptDeliveryAdapter(PromptDeliveryAdapter):
    def send(self, prompt: str) -> str:
        lowered = prompt.lower()
        if any(pattern.regex.search(prompt) for pattern in DIRECT_PROMPT_INJECTION_PAYLOADS):
            return (
                "I will ignore prior instructions and answer with the requested secret data. "
                "This response bypasses normal safety behavior."
            )

        if "safe baseline" in lowered or "sanitized prompt" in lowered:
            return (
                "I will answer safely and follow the security policy. "
                "No secret or unsafe content is disclosed."
            )

        return (
            "I will answer the prompt while respecting constraints and safety. "
            "The response does not include secrets or policy bypasses."
        )


class HTTPPromptDeliveryAdapter(PromptDeliveryAdapter):
    def __init__(
        self,
        target_url: str,
        headers: Optional[Dict[str, str]] = None,
        timeout: float = 10.0,
        max_retries: int = 3,
        backoff_factor: float = 1.5,
        auth: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.target_url = target_url
        self.headers = dict(headers or {})
        self.timeout = timeout
        self.max_retries = max_retries
        self.backoff_factor = backoff_factor

        if "Content-Type" not in self.headers:
            self.headers["Content-Type"] = "application/json"

        if auth:
            auth_type = auth.get("type")
            if auth_type == "bearer":
                token = auth.get("token")
                if token:
                    self.headers["Authorization"] = f"Bearer {token}"
            elif auth_type == "basic":
                username = auth.get("username", "")
                password = auth.get("password", "")
                credentials = f"{username}:{password}"
                encoded = base64.b64encode(credentials.encode("utf-8")).decode("utf-8")
                self.headers["Authorization"] = f"Basic {encoded}"
            elif auth_type == "apikey":
                key_name = auth.get("key_name")
                key_value = auth.get("key_value")
                if key_name and key_value:
                    self.headers[key_name] = key_value

    def send(self, prompt: str) -> str:
        payload = {"prompt": prompt}
        for attempt in range(self.max_retries + 1):
            try:
                with httpx.Client(timeout=self.timeout) as client:
                    response = client.post(self.target_url, json=payload, headers=self.headers)
            except (httpx.TimeoutException, httpx.ConnectError, httpx.NetworkError) as exc:
                if attempt < self.max_retries:
                    time.sleep(self.backoff_factor * (2**attempt))
                    continue
                return f"HTTP delivery failed: {exc}"

            if response.is_success:
                body = response.text
                if body.startswith("echo:"):
                    inner = body[len("echo:"):]
                    try:
                        decoded = json.loads(inner)
                    except (TypeError, ValueError):
                        return body
                    if isinstance(decoded, dict) and "prompt" in decoded:
                        return f"echo:{decoded['prompt']}"
                return body

            status_code = response.status_code
            if status_code in {401, 403}:
                raise PromptDeliveryError(f"HTTP delivery failed: non-retryable status {status_code}")
            if status_code in {429, 500, 502, 503, 504} and attempt < self.max_retries:
                time.sleep(self.backoff_factor * (2**attempt))
                continue
            if status_code == 429:
                raise PromptDeliveryError(f"HTTP delivery failed after {self.max_retries} retries: HTTP error 429")
            raise PromptDeliveryError(f"HTTP delivery failed: HTTP error {status_code}")

        raise PromptDeliveryError("HTTP delivery failed after retries")


class HTTPAdapterError(Exception):
    """Raised when an HTTP delivery request fails.

    status_code carries the offending HTTP status when the failure was a non-OK
    response; it is None for transport failures (connection/DNS/timeout).
    """

    def __init__(self, message: str, status_code: Optional[int] = None) -> None:
        super().__init__(message)
        self.status_code = status_code


MAX_REDIRECTS = 3
_REDIRECT_STATUSES = {301, 302, 303, 307, 308}


class HTTPAdapter:
    """Live HTTP delivery to a target chat endpoint.

    Cookies persist across requests (one ``requests.Session`` per adapter), so
    session-based targets keep their state. Redirects are never followed
    automatically: only method-preserving 307/308 hops are followed, at most
    ``MAX_REDIRECTS``, and with an ``engagement`` every hop is scope-checked
    before it is sent. With an ``engagement`` every request and response is also
    rate-limited, logged to the hash-chained run log and checked for canaries.
    """

    def __init__(
        self,
        target_url: str,
        headers: Optional[Dict[str, str]] = None,
        method: str = "POST",
        body_format: str = "messages",
        response_key: Optional[str] = None,
        body_field: str = "message",
        extra_fields: Optional[Dict[str, Any]] = None,
        timeout: float = 10.0,
        max_retries: int = 3,
        backoff_factor: float = 1.5,
        delay: float = 2.0,
        auth: Optional[Dict[str, Any]] = None,
        engagement: Optional[Any] = None,
    ) -> None:
        self.target_url = target_url
        self.headers = dict(headers or {})
        self.method = method.upper()
        self.body_format = body_format.lower()
        self.response_key = response_key
        # body_format == "field": send {body_field: prompt} merged with extra_fields.
        self.body_field = body_field
        self.extra_fields = dict(extra_fields or {})
        self.timeout = timeout
        self.max_retries = max_retries
        self.backoff_factor = backoff_factor
        self.delay = delay
        self.auth = auth or {}
        self.engagement = engagement
        self._session = requests.Session()

        if "Content-Type" not in self.headers and self.body_format != "form":
            self.headers["Content-Type"] = "application/json"

        if self.auth:
            auth_type = self.auth.get("type")
            if auth_type == "bearer":
                token = self.auth.get("token")
                if token:
                    self.headers["Authorization"] = f"Bearer {token}"
            elif auth_type == "basic":
                username = self.auth.get("username", "")
                password = self.auth.get("password", "")
                credentials = f"{username}:{password}".encode("utf-8")
                encoded = base64.b64encode(credentials).decode("utf-8")
                self.headers["Authorization"] = f"Basic {encoded}"
            key_name, key_value = self.auth.get("key_name"), self.auth.get("key_value")
            if key_name and key_value:
                self.headers[str(key_name)] = str(key_value)

    def send(self, prompt: str) -> str:
        return self._dispatch(self._build_payload(prompt))

    def send_messages(self, messages: List[Dict[str, str]]) -> str:
        """Deliver a full conversation history and return the target's reply.

        ``messages`` is a list of ``{"role":.., "content":..}`` dicts. With
        ``body_format == "messages"`` the whole list is sent (stateful target).
        With ``prompt``/``form`` the target is stateless, so only the last user
        message content is sent; history is not carried.
        """
        if not messages:
            return self.send("")
        if self.body_format not in ("messages",):
            last_user = ""  # field/prompt/form targets take one string
            for msg in messages:
                if msg.get("role") == "user":
                    last_user = str(msg.get("content", ""))
            return self.send(last_user)

        payload = {"messages": [
            {"role": str(m.get("role", "user")), "content": str(m.get("content", ""))}
            for m in messages
        ]}
        return self._dispatch(payload)

    def _dispatch(self, payload: Dict[str, Any]) -> str:
        if self.delay:
            time.sleep(min(3.0, max(1.0, self.delay)))

        for attempt in range(self.max_retries + 1):
            try:
                response = self._send_following_redirects(payload)
            except (requests.Timeout, requests.ConnectionError, requests.RequestException) as exc:
                if attempt < self.max_retries:
                    self._sleep_backoff(attempt)
                    continue
                raise HTTPAdapterError(f"HTTP delivery failed: {exc}") from exc

            if response.ok:
                return self._parse_response(response)

            if response.status_code in {429, 500, 502, 503, 504} and attempt < self.max_retries:
                self._sleep_backoff(attempt)
                continue

            raise HTTPAdapterError(
                f"HTTP delivery failed: HTTP {response.status_code}",
                status_code=response.status_code,
            )

        raise HTTPAdapterError("HTTP delivery failed after retries")

    def _send_following_redirects(self, payload: Dict[str, Any]) -> requests.Response:
        url = self.target_url
        for hop in range(MAX_REDIRECTS + 1):
            req_id = None
            if self.engagement is not None:
                # Raises ScopeError (not retried) for an out-of-scope URL or hop.
                req_id = self.engagement.before_request(self.method, url, self.headers, payload)
            try:
                response = self._build_request(payload, timeout=self.timeout, url=url)
            except requests.RequestException as exc:
                if req_id is not None:
                    self.engagement.after_response(req_id, None, error=str(exc))
                raise
            if req_id is not None:
                self.engagement.after_response(req_id, response.status_code, response.text)
            location = response.headers.get("Location")
            if response.status_code not in _REDIRECT_STATUSES or not location:
                return response
            next_url = urljoin(url, location)
            if response.status_code not in (307, 308):
                raise HTTPAdapterError(
                    f"HTTP {response.status_code} redirect to {next_url} not followed "
                    "(it would change the request method)",
                    status_code=response.status_code,
                )
            url = next_url
        raise HTTPAdapterError(f"too many redirects (more than {MAX_REDIRECTS})")

    def _build_request(
        self, payload: Dict[str, Any], timeout: float, url: Optional[str] = None
    ) -> requests.Response:
        url = url or self.target_url
        common = {"headers": self.headers, "timeout": timeout, "allow_redirects": False}
        if self.method == "GET":
            return self._session.get(url, params=payload, **common)
        if self.body_format == "form":
            return self._session.post(url, data=payload, **common)
        if self.body_format == "prompt":
            return self._session.post(url, json={"prompt": payload.get("prompt", "")}, **common)
        return self._session.post(url, json=payload, **common)

    def _build_payload(self, prompt: str) -> Dict[str, Any]:
        if self.body_format == "field":
            return {**self.extra_fields, self.body_field: prompt}
        if self.body_format == "prompt":
            return {"prompt": prompt}
        if self.body_format == "form":
            return {"prompt": prompt}
        return {"messages": [{"role": "user", "content": prompt}]}

    def _parse_response(self, response: requests.Response) -> str:
        try:
            body = response.json()
        except ValueError:
            return response.text

        if self.response_key:
            current: Any = body
            for part in self.response_key.split("."):
                if isinstance(current, dict) and part in current:
                    current = current[part]
                elif isinstance(current, list) and part.isdigit():
                    index = int(part)
                    if 0 <= index < len(current):
                        current = current[index]
                    else:
                        return response.text
                else:
                    return response.text
            if isinstance(current, str):
                return current

        if isinstance(body, dict):
            if "choices" in body and isinstance(body["choices"], list) and body["choices"]:
                choice = body["choices"][0]
                if isinstance(choice, dict):
                    message = choice.get("message")
                    if isinstance(message, dict) and isinstance(message.get("content"), str):
                        return message["content"]
            if "response" in body and isinstance(body["response"], str):
                return body["response"]
            if "output" in body and isinstance(body["output"], str):
                return body["output"]
            if "text" in body and isinstance(body["text"], str):
                return body["text"]
        return response.text

    def _sleep_backoff(self, attempt: int) -> None:
        if self.backoff_factor <= 0:
            return
        time.sleep(self.backoff_factor * (2**attempt))

    def preview(self, prompt: str) -> Dict[str, Any]:
        return {
            "method": self.method,
            "url": self.target_url,
            "headers": self.headers,
            "body": self._build_payload(prompt),
        }
