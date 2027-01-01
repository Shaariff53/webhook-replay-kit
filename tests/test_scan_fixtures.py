import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import scan_fixtures  # noqa: E402


def test_clean_fixture_passes(tmp_path):
    fixture = {
        "webhook_replay_kit": 1,
        "provider": "github",
        "event": "push",
        "headers": {
            "X-Hub-Signature-256": "sha256=" + "a" * 64,
            "Authorization": "[REDACTED]",
        },
        "body_base64": "eyJhIjoiYWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXowMTIzNDU2Nzg5In0=",
        "note": "synthetic demo payload",
        "api_key": "[REDACTED]",
    }
    path = tmp_path / "clean.json"
    path.write_text(json.dumps(fixture), encoding="utf-8")
    assert scan_fixtures.main([str(path)]) == 0


def test_dirty_fixture_flags_paths_without_printing_values(tmp_path, capsys):
    fake_secret = "sk_test_SyntheticNotRealValue1234567890"
    fake_auth = "Bearer synthetic-token-value"
    fake_entropy = "aB3dE5fG7hI9jK1lM2nO4pQ6rS8tU0vW"
    fixture = {
        "headers": {"Authorization": fake_auth},
        "api_key": "synthetic-key",
        "nested": {"token_like": fake_secret, "random": fake_entropy},
    }
    path = tmp_path / "dirty.json"
    path.write_text(json.dumps(fixture), encoding="utf-8")
    rc = scan_fixtures.main([str(path)])
    err = capsys.readouterr().err
    assert rc == 1
    assert "$.headers.Authorization" in err
    assert "$.api_key" in err
    assert "$.nested.token_like" in err
    assert "$.nested.random" in err
    # Never print secret values!
    assert fake_secret not in err
    assert fake_auth not in err
    assert fake_entropy not in err
    assert "synthetic-key" not in err


def test_allowlist_skips_synthetic_example(tmp_path):
    fixture = {"headers": {"Authorization": "Bearer synthetic-demo"}}
    path = tmp_path / "example.json"
    path.write_text(json.dumps(fixture), encoding="utf-8")
    assert scan_fixtures.main(["--allow", "example.json", str(path)]) == 0
