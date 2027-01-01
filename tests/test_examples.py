from pathlib import Path

from webhook_replay_kit.fixture import Fixture
from webhook_replay_kit.providers import get_provider

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
DEMO_SECRET = "demo-test-secret"


def test_example_fixtures_load_and_verify():
    paths = sorted(EXAMPLES.glob("*.json"))
    assert len(paths) >= 5
    for path in paths:
        fixture = Fixture.load(path)
        provider = get_provider(fixture.provider)
        sig = fixture.header(provider.signature_header)
        assert sig, f"missing {provider.signature_header} in {path.name}"
        assert provider.verify(DEMO_SECRET, fixture.body, sig), f"bad signature in {path.name}"
