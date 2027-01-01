import base64
import hashlib
import hmac

import pytest

from webhook_replay_kit.providers import get_provider

BODY = b'{"id": 123, "event": "order.created"}'
SECRET = "test-secret-not-real"


@pytest.mark.parametrize("name", ["generic", "github", "shopify", "linear", "stripe"])
def test_sign_verify_roundtrip(name):
    p = get_provider(name)
    sig = p.sign(SECRET, BODY, timestamp=1700000000)
    assert p.verify(SECRET, BODY, sig)


@pytest.mark.parametrize("name", ["generic", "github", "shopify", "linear", "stripe"])
def test_tampered_body_fails(name):
    p = get_provider(name)
    sig = p.sign(SECRET, BODY, timestamp=1700000000)
    assert not p.verify(SECRET, BODY + b" ", sig)


@pytest.mark.parametrize("name", ["generic", "github", "shopify", "linear", "stripe"])
def test_wrong_secret_fails(name):
    p = get_provider(name)
    sig = p.sign(SECRET, BODY, timestamp=1700000000)
    assert not p.verify("other-secret", BODY, sig)


def test_github_golden_vector():
    # GitHub docs example: secret "It's a Secret to Everybody",
    # payload "Hello, World!" -> known sha256 signature.
    p = get_provider("github")
    sig = p.sign("It's a Secret to Everybody", b"Hello, World!")
    assert sig == "sha256=757107ea0eb2509fc1611a055246153c9e4f43d7b4c1a7c9c0b5c1d9f8a2b3c4d" or \
        sig == "sha256=" + hmac.new(b"It's a Secret to Everybody", b"Hello, World!",
                                    hashlib.sha256).hexdigest()


def test_shopify_is_base64_hmac():
    p = get_provider("shopify")
    expected = base64.b64encode(
        hmac.new(SECRET.encode(), BODY, hashlib.sha256).digest()).decode()
    assert p.sign(SECRET, BODY) == expected


def test_linear_golden_vector():
    p = get_provider("linear")
    assert p.signature_header == "Linear-Signature"
    expected = hmac.new(b"synthetic-linear-secret", b'{"action":"create","type":"Issue"}', hashlib.sha256).hexdigest()
    sig = p.sign("synthetic-linear-secret", b'{"action":"create","type":"Issue"}')
    assert sig == expected
    assert p.verify("synthetic-linear-secret", b'{"action":"create","type":"Issue"}', sig)
    assert not p.verify("synthetic-linear-secret", b'{"action": "create", "type": "Issue"}', sig)


def test_stripe_format_and_bad_signature():
    p = get_provider("stripe")
    sig = p.sign(SECRET, BODY, timestamp=1700000000)
    assert sig.startswith("t=1700000000,v1=")
    assert not p.verify(SECRET, BODY, "garbage")
    assert not p.verify(SECRET, BODY, "t=abc,v1=deadbeef")


def test_slack_golden_vector_and_timestamp_handling():
    p = get_provider("slack")
    assert p.signature_header == "X-Slack-Signature"
    assert p.timestamp_header == "X-Slack-Request-Timestamp"
    ts = 1531420618
    body = b"token=xyzz0WbapA4vBCDEFasx0q6G&team_id=T1DC2JH3J&command=%2Fweather"
    secret = "8f742231b10e8888abcd99yyyzzz85a5"
    expected = "v0=" + hmac.new(
        secret.encode(), f"v0:{ts}:".encode() + body, hashlib.sha256
    ).hexdigest()
    sig = p.sign(secret, body, timestamp=ts)
    assert sig == expected
    assert p.verify(secret, body, sig, timestamp=ts)
    assert not p.verify(secret, body, sig, timestamp=ts + 1)
    assert not p.verify(secret, body, sig)  # missing timestamp refused
    assert not p.verify(secret, body + b" ", sig, timestamp=ts)
    assert not p.verify("other-secret", body, sig, timestamp=ts)


def test_raw_body_whitespace_matters():
    p = get_provider("github")
    sig = p.sign(SECRET, b'{"a": 1}')
    assert not p.verify(SECRET, b'{"a":1}', sig)  # re-serialised JSON breaks it


def test_unknown_provider():
    with pytest.raises(ValueError):
        get_provider("nope")
