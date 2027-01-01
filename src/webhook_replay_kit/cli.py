"""Command line interface. Exit codes: 0 pass, 1 assertion/signature
failure, 2 usage/input error. Secrets are read only from environment
variables named by the user and are never printed or stored."""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

from .capture import capture_one
from .fixture import Fixture
from .providers import get_provider
from .redact import redact_fixture
from .replay import replay


def _secret(env_name: str | None) -> str | None:
    if not env_name:
        return None
    value = os.environ.get(env_name)
    if not value:
        raise ValueError(f"environment variable {env_name} is not set or empty")
    return value


def _load(path: str) -> Fixture:
    try:
        return Fixture.load(path)
    except FileNotFoundError:
        raise ValueError(f"fixture not found: {path}") from None
    except (ValueError, json.JSONDecodeError) as exc:
        raise ValueError(f"invalid fixture {path}: {exc}") from None


def _timestamp_for(provider, fixture: Fixture, *, generate_if_missing: bool = False) -> int:
    """Read a provider's timestamp header from a fixture, or fail clearly."""
    header = getattr(provider, "timestamp_header", None)
    if not header or (generate_if_missing and fixture.header(header) is None):
        return int(time.time())
    raw = fixture.header(header)
    if raw is None:
        raise ValueError(f"missing {header} header in fixture")
    try:
        return int(raw)
    except ValueError:
        raise ValueError(f"{header} must be an integer, got {raw!r}") from None


def cmd_create(args) -> int:
    body = Path(args.body_file).read_bytes() if args.body_file else args.body.encode()
    fixture = Fixture(provider=args.provider, event=args.event, path=args.path, body=body)
    secret = _secret(args.secret_env)
    if secret:
        provider = get_provider(args.provider)
        timestamp = _timestamp_for(provider, fixture, generate_if_missing=True)
        if getattr(provider, "timestamp_header", None):
            fixture.set_header(provider.timestamp_header, str(timestamp))
        fixture.set_header(provider.signature_header, provider.sign(secret, body, timestamp=timestamp))
    fixture.save(args.out)
    print(f"wrote {args.out} ({len(body)} body bytes, provider={args.provider})")
    return 0


def cmd_capture(args) -> int:
    print(f"listening on http://127.0.0.1:{args.port} — send one webhook, Ctrl-C to stop")
    fixture = capture_one(port=args.port, provider=args.provider, event=args.event,
                          timeout=args.timeout)
    fixture.save(args.out)
    print(f"captured {fixture.method} {fixture.path} ({len(fixture.body)} bytes) -> {args.out}")
    print("review and redact before committing: webhook-replay redact "
          f"{args.out} --out {args.out}.safe.json")
    return 0


def cmd_redact(args) -> int:
    fixture = redact_fixture(_load(args.fixture), extra_fields=args.field)
    fixture.save(args.out)
    print(f"redacted {len(fixture.redactions)} field(s) -> {args.out}")
    for path in fixture.redactions:
        print(f"  {path}")
    print("review the result before committing; redaction is best-effort")
    return 0


def cmd_verify(args) -> int:
    fixture = _load(args.fixture)
    provider = get_provider(fixture.provider)
    signature = fixture.header(provider.signature_header)
    if not signature:
        print(f"FAIL: no {provider.signature_header} header in fixture", file=sys.stderr)
        return 1
    secret = _secret(args.secret_env)
    if not secret:
        raise ValueError("--secret-env is required for verify")
    header = getattr(provider, "timestamp_header", None)
    if header:
        try:
            timestamp = _timestamp_for(provider, fixture)
        except ValueError as exc:
            print(f"FAIL: {exc}", file=sys.stderr)
            return 1
        ok = provider.verify(secret, fixture.body, signature, timestamp=timestamp)
    else:
        ok = provider.verify(secret, fixture.body, signature)
    print("OK: signature valid for raw body" if ok else "FAIL: signature does not match raw body")
    return 0 if ok else 1


def cmd_sign(args) -> int:
    fixture = _load(args.fixture)
    provider = get_provider(fixture.provider)
    secret = _secret(args.secret_env)
    if not secret:
        raise ValueError("--secret-env is required for sign")
    timestamp = int(time.time())
    header = getattr(provider, "timestamp_header", None)
    if header:
        fixture.set_header(header, str(timestamp))
    fixture.set_header(provider.signature_header, provider.sign(secret, fixture.body, timestamp=timestamp))
    fixture.save(args.out or args.fixture)
    print(f"signed with {provider.signature_header} -> {args.out or args.fixture}")
    return 0


def cmd_inspect(args) -> int:
    fixture = _load(args.fixture)
    summary = {
        "provider": fixture.provider, "event": fixture.event,
        "method": fixture.method, "path": fixture.path,
        "body_bytes": len(fixture.body), "headers": sorted(fixture.headers),
        "expected_status": fixture.expected_status,
        "redactions": fixture.redactions, "captured_at": fixture.captured_at,
    }
    print(json.dumps(summary, indent=2))
    return 0


def _parse_json_assertion(value: str) -> tuple[str, str]:
    if "=" not in value:
        raise ValueError("--assert-json must use path=value")
    path, expected = value.split("=", 1)
    if not path:
        raise ValueError("--assert-json path must not be empty")
    return path, expected


def cmd_replay(args) -> int:
    fixture = _load(args.fixture)
    assertions = [_parse_json_assertion(value) for value in args.assert_json]
    results = replay(fixture, args.to, secret=_secret(args.secret_env),
                     repeat=args.repeat, timeout=args.timeout,
                     allow_remote=args.allow_remote, json_assertions=assertions)
    expected = args.expect_status or fixture.expected_status
    passed = all(r.ok and r.status == expected for r in results)
    if args.format == "json":
        print(json.dumps({
            "url": args.to, "expected_status": expected, "passed": passed,
            "attempts": [vars(r) for r in results],
        }, indent=2))
    else:
        for r in results:
            status = r.status if r.status is not None else "ERROR"
            print(f"attempt {r.attempt}: {status} in {r.elapsed_ms}ms"
                  + (f" ({r.error})" if r.error else ""))
            for failure in r.assertion_failures:
                print(f"  JSON assertion failed: {failure}")
        if args.repeat > 1:
            statuses = [r.status for r in results]
            print(f"duplicate-delivery statuses: {statuses} "
                  "(same event sent repeatedly; check your handler is idempotent)")
        print("PASS" if passed else f"FAIL: expected status {expected} on every attempt")
    return 0 if passed else 1


def cmd_export_pytest(args) -> int:
    fixture = _load(args.fixture)
    code = f'''"""Generated by webhook-replay export-pytest. Edit freely."""
import os
import urllib.request

from webhook_replay_kit import Fixture, replay


def test_webhook_{fixture.provider}():
    fixture = Fixture.load({args.fixture!r})
    url = os.environ.get("WEBHOOK_URL", "http://localhost:8000{fixture.path}")
    results = replay(fixture, url, secret=os.environ.get("WEBHOOK_SECRET"),
                     repeat=2)  # duplicate delivery must stay idempotent
    assert all(r.status == {fixture.expected_status} for r in results), results
'''
    Path(args.out).write_text(code, encoding="utf-8")
    print(f"wrote {args.out}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="webhook-replay",
                                     description="Capture, redact, re-sign and replay webhook fixtures.")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("create", help="create a fixture from a body")
    p.add_argument("--provider", default="generic")
    p.add_argument("--event", default="")
    p.add_argument("--path", default="/webhook")
    p.add_argument("--body", default="{}")
    p.add_argument("--body-file")
    p.add_argument("--secret-env")
    p.add_argument("--out", required=True)
    p.set_defaults(func=cmd_create)

    p = sub.add_parser("capture", help="capture one webhook on localhost")
    p.add_argument("--port", type=int, default=8787)
    p.add_argument("--provider", default="generic")
    p.add_argument("--event", default="")
    p.add_argument("--timeout", type=float, default=120.0)
    p.add_argument("--out", required=True)
    p.set_defaults(func=cmd_capture)

    p = sub.add_parser("redact", help="redact secrets/PII from a fixture")
    p.add_argument("fixture")
    p.add_argument("--field", action="append", default=[],
                   help="extra JSON field name to redact (repeatable)")
    p.add_argument("--out", required=True)
    p.set_defaults(func=cmd_redact)

    p = sub.add_parser("verify", help="verify the fixture signature")
    p.add_argument("fixture")
    p.add_argument("--secret-env", required=True)
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("sign", help="(re-)sign a fixture with a test secret")
    p.add_argument("fixture")
    p.add_argument("--secret-env", required=True)
    p.add_argument("--out")
    p.set_defaults(func=cmd_sign)

    p = sub.add_parser("inspect", help="summarise a fixture without printing its body")
    p.add_argument("fixture")
    p.set_defaults(func=cmd_inspect)

    p = sub.add_parser("replay", help="replay a fixture against an endpoint")
    p.add_argument("fixture")
    p.add_argument("--to", required=True)
    p.add_argument("--secret-env")
    p.add_argument("--expect-status", type=int)
    p.add_argument(
        "--assert-json", action="append", default=[], metavar="PATH=VALUE",
        help="assert a JSON response value (repeatable; valid JSON values parse as JSON, otherwise strings)",
    )
    p.add_argument("--repeat", type=int, default=1,
                   help="send the same event N times to test idempotency")
    p.add_argument("--timeout", type=float, default=10.0)
    p.add_argument("--allow-remote", action="store_true",
                   help="allow non-localhost targets (use with care)")
    p.add_argument("--format", choices=["text", "json"], default="text")
    p.set_defaults(func=cmd_replay)

    p = sub.add_parser("export-pytest", help="generate a pytest test from a fixture")
    p.add_argument("fixture")
    p.add_argument("--out", required=True)
    p.set_defaults(func=cmd_export_pytest)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (ValueError, TimeoutError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
