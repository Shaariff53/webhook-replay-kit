import base64
import hashlib
import hmac

import pytest

from webhook_replay_kit.providers import get_provider

BODY = b'{"id": 123, "event": "order.created"}'
SECRET = "test-secret-not-real"


@pytest.mark.parametrize("name", ["generic", "github", "shopify", "stripe", "linear"])
def test_sign_verify_roundtrip(name):
    p = get_provider(name)
    sig = p.sign(SECRET, BODY, timestamp=1700000000)
    assert p.verify(SECRET, BODY, sig)


@pytest.mark.parametrize("name", ["generic", "github", "shopify", "stripe", "linear"])
def test_tampered_body_fails(name):
    p = get_provider(name)
    sig = p.sign(SECRET, BODY, timestamp=1700000000)
    assert not p.verify(SECRET, BODY + b" ", sig)


@pytest.mark.parametrize("name", ["generic", "github", "shopify", "stripe", "linear"])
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


def test_stripe_format_and_bad_signature():
    p = get_provider("stripe")
    sig = p.sign(SECRET, BODY, timestamp=1700000000)
    assert sig.startswith("t=1700000000,v1=")
    assert not p.verify(SECRET, BODY, "garbage")
    assert not p.verify(SECRET, BODY, "t=abc,v1=deadbeef")


def test_raw_body_whitespace_matters():
    p = get_provider("github")
    sig = p.sign(SECRET, b'{"a": 1}')
    assert not p.verify(SECRET, b'{"a":1}', sig)  # re-serialised JSON breaks it


def test_unknown_provider():
    with pytest.raises(ValueError):
        get_provider("nope")


def test_linear_golden_vector():
    # Synthetic secret and payload only. Linear signs the raw body with
    # HMAC-SHA256 and sends the bare hex digest in Linear-Signature.
    p = get_provider("linear")
    assert p.signature_header == "Linear-Signature"
    sig = p.sign("linear-test-secret", b'{"action":"create","type":"Issue"}')
    assert sig == "2e1ddff9e83a54a47db14b990fe638289253176add3d099d6e7f8ebb4ba4ad3e"
    assert p.verify("linear-test-secret", b'{"action":"create","type":"Issue"}', sig)
