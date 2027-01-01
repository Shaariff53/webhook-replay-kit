import json
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from webhook_replay_kit import Fixture, replay
from webhook_replay_kit.capture import capture_one
from webhook_replay_kit.cli import main
from webhook_replay_kit.providers import get_provider

SECRET = "test-secret-not-real"


class Handler(BaseHTTPRequestHandler):
    received = []
    seen_ids = set()

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length)
        Handler.received.append((dict(self.headers), body))
        if self.path == "/non-json":
            payload = b"not-json"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        event_id = json.loads(body).get("id")
        duplicate = event_id in Handler.seen_ids
        Handler.seen_ids.add(event_id)
        payload = json.dumps({
            "duplicate": duplicate,
            "event": {"id": event_id},
            "items": [{"sku": "sample-sku"}],
            "meta": {"café": "yes"},
        }).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):
        pass


@pytest.fixture()
def server():
    Handler.received, Handler.seen_ids = [], set()
    srv = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{srv.server_port}/webhook"
    srv.shutdown()


def test_replay_exact_bytes_and_resign(server):
    body = b'{ "id": 7,  "event": "ping" }'  # odd spacing must survive
    fixture = Fixture(provider="github", body=body,
                      headers={"X-Hub-Signature-256": "sha256=stale"})
    results = replay(fixture, server, secret=SECRET, repeat=2)
    assert [r.status for r in results] == [200, 200]
    headers, received_body = Handler.received[0]
    assert received_body == body
    expected = get_provider("github").sign(SECRET, body)
    assert headers["X-Hub-Signature-256"] == expected
    # duplicate delivery: second response flags the duplicate id
    assert json.loads(Handler.received[1][1])["id"] == 7


def test_replay_json_assertions_match_nested_keys_and_array_indexes(server):
    fixture = Fixture(body=b'{"id": 7}')
    result = replay(
        fixture, server,
        json_assertions=[
            ("event.id", "7"),
            ("duplicate", "false"),
            ("items[0].sku", "sample-sku"),
            ("meta.café", "yes"),
        ],
    )[0]
    assert result.ok
    assert result.assertion_failures == []


def test_replay_json_assertions_report_mismatch_and_missing_path(server):
    fixture = Fixture(body=b'{"id": 7}')
    result = replay(
        fixture, server,
        json_assertions=[
            ("event.id", "8"),
            ("duplicate", "0"),
            ("missing.value", "1"),
            ("items[4].sku", "sample-sku"),
        ],
    )[0]
    assert not result.ok
    assert result.assertion_failures == [
        "event.id: JSON value did not match",
        "duplicate: JSON value did not match",
        "missing.value: JSON path not found",
        "items[4].sku: JSON path not found",
    ]


def test_replay_connection_error_does_not_report_json_assertion_failure():
    fixture = Fixture(body=b'{"id": 7}')
    result = replay(
        fixture, "http://127.0.0.1:0/webhook", timeout=0.2,
        json_assertions=[("id", "7")],
    )[0]
    assert result.status is None
    assert result.error
    assert result.assertion_failures == []
    assert not result.ok


def test_replay_json_assertions_reject_non_json_response(server):
    fixture = Fixture(body=b'{"id": 7}')
    url = server.rsplit("/", 1)[0] + "/non-json"
    result = replay(fixture, url, json_assertions=[("id", "7")])[0]
    assert result.status == 200
    assert not result.ok
    assert result.assertion_failures == ["response is not valid JSON"]


def test_replay_json_assertion_rejects_invalid_path(server):
    with pytest.raises(ValueError, match="invalid JSON path"):
        replay(Fixture(body=b'{"id": 7}'), server, json_assertions=[("items..id", "7")])


def test_replay_refuses_remote_without_flag():
    with pytest.raises(ValueError, match="allow-remote"):
        replay(Fixture(body=b"{}"), "https://example.com/webhook")


def test_capture_one():
    result = {}

    def run():
        result["fixture"] = capture_one(port=0, provider="generic", timeout=10)

    # capture_one binds a fixed port; use a real free-ish port instead
    import socket
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    def run2():
        result["fixture"] = capture_one(port=port, provider="shopify",
                                        event="orders/create", timeout=10)

    thread = threading.Thread(target=run2, daemon=True)
    thread.start()
    import time
    for _ in range(50):
        try:
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/webhooks/orders",
                data=b'{"id": 1}', headers={"Content-Type": "application/json"},
                method="POST")
            with urllib.request.urlopen(req, timeout=2) as resp:
                assert resp.status == 200
            break
        except Exception:
            time.sleep(0.1)
    thread.join(timeout=10)
    fixture = result["fixture"]
    assert fixture.body == b'{"id": 1}'
    assert fixture.path == "/webhooks/orders"
    assert fixture.provider == "shopify"


def test_cli_create_verify_redact_replay(tmp_path, server, monkeypatch, capsys):
    monkeypatch.setenv("HOOK_SECRET", SECRET)
    out = tmp_path / "f.json"
    assert main(["create", "--provider", "github", "--event", "push",
                 "--body", '{"id": 9, "email": "a@b.example"}',
                 "--secret-env", "HOOK_SECRET", "--out", str(out)]) == 0
    assert main(["verify", str(out), "--secret-env", "HOOK_SECRET"]) == 0
    monkeypatch.setenv("HOOK_SECRET", "wrong")
    assert main(["verify", str(out), "--secret-env", "HOOK_SECRET"]) == 1
    monkeypatch.setenv("HOOK_SECRET", SECRET)

    safe = tmp_path / "safe.json"
    assert main(["redact", str(out), "--out", str(safe)]) == 0
    assert "a@b.example" not in safe.read_text()
    # redacted body no longer matches old signature; re-sign then verify
    assert main(["verify", str(safe), "--secret-env", "HOOK_SECRET"]) == 1
    assert main(["sign", str(safe), "--secret-env", "HOOK_SECRET"]) == 0
    assert main(["verify", str(safe), "--secret-env", "HOOK_SECRET"]) == 0

    assert main(["replay", str(safe), "--to", server,
                 "--secret-env", "HOOK_SECRET", "--repeat", "2",
                 "--expect-status", "200"]) == 0
    assert main(["replay", str(safe), "--to", server,
                 "--expect-status", "201"]) == 1
    assert main(["inspect", str(safe)]) == 0
    assert SECRET not in capsys.readouterr().out


def test_cli_replay_accepts_repeatable_json_assertions(tmp_path, server, capsys):
    fixture_path = tmp_path / "fixture.json"
    Fixture(body=b'{"id": 7}').save(fixture_path)

    assert main([
        "replay", str(fixture_path), "--to", server,
        "--assert-json", "event.id=7",
        "--assert-json", "duplicate=false",
        "--assert-json", "items[0].sku=sample-sku",
    ]) == 0
    assert "PASS" in capsys.readouterr().out

    assert main([
        "replay", str(fixture_path), "--to", server,
        "--assert-json", "event.id=8",
    ]) == 1
    output = capsys.readouterr().out
    assert "event.id: JSON value did not match" in output


def test_cli_errors(tmp_path):
    fixture_path = tmp_path / "fixture.json"
    Fixture(body=b"{}").save(fixture_path)
    assert main([
        "replay", str(fixture_path), "--to", "http://localhost:8000",
        "--assert-json", "missing-separator",
    ]) == 2
    assert main(["verify", str(tmp_path / "missing.json"),
                 "--secret-env", "HOOK_SECRET"]) == 2
    bad = tmp_path / "bad.json"
    bad.write_text("not json")
    assert main(["inspect", str(bad)]) == 2


def test_cli_slack_timestamp_round_trip(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HOOK_SECRET", SECRET)
    fixture_path = tmp_path / "slack.json"
    body = '{"id": 11}'
    assert main(["create", "--provider", "slack", "--body", body,
                 "--secret-env", "HOOK_SECRET", "--out", str(fixture_path)]) == 0
    fixture = Fixture.load(fixture_path)
    ts = fixture.header("X-Slack-Request-Timestamp")
    assert ts and ts.isdigit()
    provider = get_provider("slack")
    assert fixture.header("X-Slack-Signature") == provider.sign(
        SECRET, body.encode(), timestamp=int(ts)
    )
    assert main(["verify", str(fixture_path), "--secret-env", "HOOK_SECRET"]) == 0
    capsys.readouterr()

    # Changing or removing the timestamp must fail verification.
    fixture.set_header("X-Slack-Request-Timestamp", str(int(ts) + 1))
    fixture.save(fixture_path)
    assert main(["verify", str(fixture_path), "--secret-env", "HOOK_SECRET"]) == 1
    del fixture.headers["X-Slack-Request-Timestamp"]
    fixture.save(fixture_path)
    assert main(["verify", str(fixture_path), "--secret-env", "HOOK_SECRET"]) == 1
    assert "X-Slack-Request-Timestamp" in capsys.readouterr().err
    fixture.set_header("X-Slack-Request-Timestamp", "not-an-int")
    fixture.save(fixture_path)
    assert main(["verify", str(fixture_path), "--secret-env", "HOOK_SECRET"]) == 1
    assert "must be an integer" in capsys.readouterr().err

    # Re-signing refreshes both headers together.
    assert main(["sign", str(fixture_path), "--secret-env", "HOOK_SECRET"]) == 0
    fixture = Fixture.load(fixture_path)
    assert fixture.header("X-Slack-Request-Timestamp").isdigit()
    assert fixture.header("X-Slack-Signature") == provider.sign(
        SECRET, body.encode(), timestamp=int(fixture.header("X-Slack-Request-Timestamp"))
    )
    assert main(["verify", str(fixture_path), "--secret-env", "HOOK_SECRET"]) == 0
    assert SECRET not in capsys.readouterr().out


def test_cli_slack_replay_refreshes_signature_and_timestamp(tmp_path, server, monkeypatch):
    monkeypatch.setenv("HOOK_SECRET", SECRET)
    fixture_path = tmp_path / "slack.json"
    body = '{"id": 12}'
    assert main(["create", "--provider", "slack", "--body", body,
                 "--secret-env", "HOOK_SECRET", "--out", str(fixture_path)]) == 0
    fixture = Fixture.load(fixture_path)
    # Deliberately stale timestamp: replay must refresh both headers.
    fixture.set_header("X-Slack-Request-Timestamp", "1")
    fixture.set_header("X-Slack-Signature", "v0=stale")
    fixture.save(fixture_path)

    Handler.received.clear()
    assert main(["replay", str(fixture_path), "--to", server,
                 "--secret-env", "HOOK_SECRET", "--expect-status", "200"]) == 0
    headers, sent_body = Handler.received[-1]
    sent_ts = headers["X-Slack-Request-Timestamp"]
    assert sent_ts != "1" and sent_ts.isdigit()
    assert headers["X-Slack-Signature"] == get_provider("slack").sign(
        SECRET, sent_body, timestamp=int(sent_ts)
    )
