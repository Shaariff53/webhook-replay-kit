"""Replay a fixture against a local (by default) endpoint."""
from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from urllib.parse import urlparse

from .fixture import Fixture
from .providers import get_provider

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


@dataclass
class ReplayResult:
    attempt: int
    status: int | None
    elapsed_ms: float
    body_preview: str
    error: str = ""
    assertion_failures: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.error == "" and self.status is not None and not self.assertion_failures


def is_local_url(url: str) -> bool:
    return (urlparse(url).hostname or "") in LOCAL_HOSTS


_MISSING = object()
_JSON_PATH_TOKEN = re.compile(r"(?:^|\.)([^.\[\]]+)|\[(\d+)\]")


def _parse_json_path(path: str) -> list[str | int]:
    if not isinstance(path, str) or not path:
        raise ValueError("JSON assertion path must not be empty")
    if any(ord(char) < 32 for char in path):
        raise ValueError("JSON assertion path must not contain control characters")
    tokens: list[str | int] = []
    position = 0
    while position < len(path):
        match = _JSON_PATH_TOKEN.match(path, position)
        if not match:
            raise ValueError(
                f"invalid JSON path {path!r}; use dot-separated keys and numeric [index] selectors"
            )
        key, index = match.groups()
        tokens.append(int(index) if index is not None else key)
        position = match.end()
    if not tokens:
        raise ValueError("JSON assertion path must not be empty")
    return tokens


def _expected_json_value(value: str) -> object:
    try:
        return json.loads(value)
    except json.JSONDecodeError:
        return value


def _json_values_equal(actual: object, expected: object) -> bool:
    if isinstance(actual, bool) or isinstance(expected, bool):
        return type(actual) is type(expected) and actual == expected
    if isinstance(actual, (int, float)) and isinstance(expected, (int, float)):
        return actual == expected
    if type(actual) is not type(expected):
        return False
    if isinstance(actual, list):
        return len(actual) == len(expected) and all(
            _json_values_equal(left, right) for left, right in zip(actual, expected)
        )
    if isinstance(actual, dict):
        return actual.keys() == expected.keys() and all(
            _json_values_equal(actual[key], expected[key]) for key in actual
        )
    return actual == expected


def _resolve_json_path(document: object, tokens: list[str | int]) -> object:
    current = document
    for token in tokens:
        if isinstance(token, int):
            if not isinstance(current, list) or token >= len(current):
                return _MISSING
            current = current[token]
        else:
            if not isinstance(current, dict) or token not in current:
                return _MISSING
            current = current[token]
    return current


def _evaluate_json_assertions(
    payload: bytes,
    assertions: list[tuple[str, list[str | int], object]],
) -> list[str]:
    if not assertions:
        return []
    try:
        document = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return ["response is not valid JSON"]
    failures = []
    for path, tokens, expected in assertions:
        actual = _resolve_json_path(document, tokens)
        if actual is _MISSING:
            failures.append(f"{path}: JSON path not found")
        elif not _json_values_equal(actual, expected):
            failures.append(f"{path}: JSON value did not match")
    return failures


def replay(
    fixture: Fixture,
    url: str,
    *,
    secret: str | None = None,
    repeat: int = 1,
    timeout: float = 10.0,
    allow_remote: bool = False,
    json_assertions: list[tuple[str, str]] | None = None,
) -> list[ReplayResult]:
    parsed_assertions = [
        (path, _parse_json_path(path), _expected_json_value(expected))
        for path, expected in (json_assertions or [])
    ]
    if repeat < 1:
        raise ValueError("repeat must be >= 1")
    if not is_local_url(url) and not allow_remote:
        raise ValueError(
            "refusing to replay to a non-local URL without --allow-remote "
            f"(got host {urlparse(url).hostname!r})"
        )
    headers = dict(fixture.headers)
    headers.setdefault("Content-Type", fixture.content_type)
    if secret:
        provider = get_provider(fixture.provider)
        # Drop any stale signature, then re-sign the exact raw bytes.
        drop = {provider.signature_header.lower()}
        header = getattr(provider, "timestamp_header", None)
        timestamp: int | None = None
        if header:
            drop.add(header.lower())
            timestamp = int(time.time())
        headers = {k: v for k, v in headers.items() if k.lower() not in drop}
        if header:
            headers[header] = str(timestamp)
        headers[provider.signature_header] = provider.sign(secret, fixture.body, timestamp=timestamp)
    results: list[ReplayResult] = []
    for attempt in range(1, repeat + 1):
        request = urllib.request.Request(
            url, data=fixture.body, headers=headers, method=fixture.method
        )
        start = time.perf_counter()
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                status, payload = response.status, response.read()
            error = ""
        except urllib.error.HTTPError as exc:
            status, payload, error = exc.code, exc.read(), ""
        except Exception as exc:  # connection refused, timeout, DNS...
            status, payload, error = None, b"", f"{type(exc).__name__}: {exc}"
        elapsed = (time.perf_counter() - start) * 1000
        assertion_failures = (
            _evaluate_json_assertions(payload, parsed_assertions)
            if status is not None else []
        )
        results.append(ReplayResult(
            attempt=attempt, status=status, elapsed_ms=round(elapsed, 1),
            body_preview=payload[:200].decode("utf-8", "replace"), error=error,
            assertion_failures=assertion_failures,
        ))
    return results
