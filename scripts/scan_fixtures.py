"""Scan committed webhook fixture JSON files for unredacted secret-looking fields.

Exits with 0 when clean, 1 when findings are detected, and 2 on usage errors.
Never prints secret values — only the file path, JSON path, and reason.
"""
from __future__ import annotations

import json
import math
import re
import sys
from pathlib import Path
from typing import Any

SECRET_HEADER_NAMES = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-access-token",
        "api-key",
    }
)

SECRET_FIELD_NAMES = frozenset(
    {
        "api_key",
        "apikey",
        "access_token",
        "refresh_token",
        "client_secret",
        "secret",
        "password",
        "private_key",
        "webhook_secret",
        "signing_secret",
    }
)

TOKEN_PATTERNS = (
    re.compile(r"\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgho_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
)

# Signature headers contain deterministic HMAC digests over synthetic payloads;
# do not flag them as unredacted credentials.
ALLOWLIST_HEADERS = frozenset(
    {
        "x-webhook-replay-signature",
        "x-hub-signature-256",
        "x-shopify-hmac-sha256",
        "linear-signature",
        "stripe-signature",
        "x-slack-signature",
    }
)

REDACTED_MARKERS = frozenset({"[REDACTED]", "REDACTED", "***", "<REDACTED>", ""})


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_high_entropy_token(value: str) -> bool:
    if len(value) < 28 or " " in value or value in REDACTED_MARKERS:
        return False
    return _shannon_entropy(value) >= 4.0


def scan_object(
    obj: Any,
    path: str = "$",
    *,
    in_headers: bool = False,
) -> list[tuple[str, str]]:
    """Return list of (json_path, reason) findings without ever including values."""
    findings: list[tuple[str, str]] = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            key_str = str(key)
            key_lower = key_str.lower()
            child_path = f"{path}.{key_str}"
            if in_headers:
                if key_lower in ALLOWLIST_HEADERS:
                    continue
                if key_lower in SECRET_HEADER_NAMES:
                    if not (isinstance(value, str) and value in REDACTED_MARKERS):
                        findings.append((child_path, "secret header name"))
                        continue
            elif key_lower == "headers" and isinstance(value, dict):
                findings.extend(scan_object(value, child_path, in_headers=True))
                continue
            elif key_lower == "body_base64":
                # Raw webhook bytes are base64-encoded by design; skip entropy check.
                continue
            elif key_lower in SECRET_FIELD_NAMES:
                if not (isinstance(value, str) and value in REDACTED_MARKERS):
                    findings.append((child_path, "secret field name"))
                    continue
            findings.extend(scan_object(value, child_path, in_headers=False))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            findings.extend(scan_object(item, f"{path}[{idx}]", in_headers=False))
    elif isinstance(obj, str):
        if any(pat.search(obj) for pat in TOKEN_PATTERNS):
            findings.append((path, "known token prefix"))
        elif _is_high_entropy_token(obj):
            findings.append((path, "high-entropy string"))
    return findings


def scan_file(file_path: Path, allowlist: set[str] | None = None) -> list[tuple[str, str, str]]:
    """Scan one fixture JSON file and return (file, json_path, reason) tuples."""
    if allowlist and any(file_path.as_posix().endswith(item) or file_path.name == item for item in allowlist):
        return []
    data = json.loads(file_path.read_text(encoding="utf-8"))
    return [(str(file_path), jp, reason) for jp, reason in scan_object(data)]


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    allowlist: set[str] = set()
    targets: list[Path] = []
    i = 0
    while i < len(args):
        if args[i] == "--allow" and i + 1 < len(args):
            allowlist.add(args[i + 1])
            i += 2
        else:
            targets.append(Path(args[i]))
            i += 1
    if not targets:
        print("usage: python scripts/scan_fixtures.py [--allow PATH] FILE...", file=sys.stderr)
        return 2

    all_findings: list[tuple[str, str, str]] = []
    for target in targets:
        if not target.is_file():
            print(f"error: not a file: {target}", file=sys.stderr)
            return 2
        try:
            all_findings.extend(scan_file(target, allowlist=allowlist))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"error: failed to read {target}: {exc}", file=sys.stderr)
            return 2

    for file_str, json_path, reason in all_findings:
        print(f"SECRET_SCAN: {file_str} {json_path} ({reason})", file=sys.stderr)
    return 1 if all_findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
