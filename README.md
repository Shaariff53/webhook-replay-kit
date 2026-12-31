# webhook-replay-kit

**Turn a webhook into a safe, portable regression fixture you can commit to your repo — then re-sign and replay it locally or in CI, no tunnel required.**

Webhook debugging usually means a tunnel (ngrok), a hosted capture page, or a provider-specific CLI. None of those gives you a version-controlled test fixture. And the classic failure — signature verification failing because your framework parsed and re-serialised the JSON before you checked the HMAC — only reproduces with the *exact raw bytes*.

webhook-replay captures those raw bytes, redacts secrets/PII, re-signs with a test secret, and replays the event against your handler — including duplicate delivery, so you can prove your handler is idempotent.

## Quick start

```bash
pip install webhook-replay-kit   # or: pip install -e . from a clone
export SHOPIFY_TEST_SECRET="your-test-secret"   # never a production secret

# 1. Capture one webhook on localhost (point your provider/test sender at it)
webhook-replay capture --port 8787 --provider shopify --event orders/create \
  --out fixtures/order-created.json

# 2. Redact secrets/PII so the fixture is safe to commit (review the result!)
webhook-replay redact fixtures/order-created.json \
  --out fixtures/order-created.safe.json

# 3. Re-sign the redacted fixture with your test secret and verify it
webhook-replay sign fixtures/order-created.safe.json --secret-env SHOPIFY_TEST_SECRET
webhook-replay verify fixtures/order-created.safe.json --secret-env SHOPIFY_TEST_SECRET

# 4. Replay it against your local handler — twice, to test idempotency
webhook-replay replay fixtures/order-created.safe.json \
  --to http://localhost:8000/webhooks/shopify \
  --secret-env SHOPIFY_TEST_SECRET --repeat 2 --expect-status 200 \
  --assert-json "data.id=123" --assert-json "accepted=true"
```

`--assert-json PATH=VALUE` can be repeated. Paths use dot-separated object keys
and zero-based array indexes, for example `event.id` or `items[0].sku`.
Expected values are parsed as JSON when valid (`123`, `true`, `null`, arrays,
objects, or quoted JSON strings); otherwise they are treated as plain strings.
A missing path, value mismatch, or non-JSON response fails the replay with
exit code `1`. Failure output identifies the path without printing its actual
response value.

No capture handy? Create a fixture from a body:

```bash
webhook-replay create --provider github --event push \
  --body '{"id": 1, "action": "opened"}' \
  --secret-env GITHUB_TEST_SECRET --out fixtures/push.json
```

Generate a pytest test from a fixture:

```bash
webhook-replay export-pytest fixtures/order-created.safe.json \
  --out tests/test_shopify_webhook.py
```

## Providers (v0.1)

| Provider | Signature header | Scheme |
|---|---|---|
| `generic` | `X-Webhook Replay Kit-Signature` | `sha256=` + HMAC-SHA256 hex of raw body |
| `github` | `X-Hub-Signature-256` | `sha256=` + HMAC-SHA256 hex of raw body |
| `shopify` | `X-Shopify-Hmac-Sha256` | base64 HMAC-SHA256 of raw body |
| `stripe` | `Stripe-Signature` | `t=<ts>,v1=` HMAC-SHA256 hex of `<ts>.<body>` |
| `linear` | `Linear-Signature` | HMAC-SHA256 hex of raw body |

For Linear, verify against the exact raw request body bytes you received. If your framework parses the JSON first, keep the original bytes aside for the `Linear-Signature` check, because re-serialising the parsed JSON can change the bytes and break the signature.

Slack, Twilio and more are planned as small provider modules — see [good first issues](https://github.com/Shaariff53/webhook-replay-kit/labels/good%20first%20issue).

## Safety defaults

- Secrets are read **only** from an environment variable you name (`--secret-env`), never stored in a fixture, never printed.
- Capture binds to `127.0.0.1` only.
- Replay refuses non-localhost targets unless you pass `--allow-remote`.
- Redaction replaces known secret/PII headers and JSON fields and reports the paths changed (never the original values). It is **best-effort, not a guarantee** — always review a fixture before committing it. Use test secrets and synthetic payloads where you can.
- Exit codes: `0` pass, `1` assertion/signature failure, `2` usage/input error — CI-friendly. `--format json` on `replay` for machine-readable output.

## Fixture format

Plain JSON: provider, event, method, path, headers, `body_base64` (the exact raw bytes), content type, capture time, expected status, and the list of redacted paths. See [`examples/`](examples/) for synthetic fixtures.

## Use as a library

```python
from webhook_replay_kit import Fixture, redact_fixture, replay

fixture = redact_fixture(Fixture.load("fixtures/order-created.json"))
results = replay(fixture, "http://localhost:8000/webhooks/shopify",
                 secret="test-secret", repeat=2)
assert all(r.status == 200 for r in results)
```

## Development

```bash
git clone https://github.com/Shaariff53/webhook-replay-kit
cd webhook-replay-kit
pip install -e ".[dev]"
python -m pytest
```

Python 3.11+, standard library only at runtime.

## How this differs from tunnels and hosted capture

Tunnels (ngrok, Cloudflare Tunnel) expose your localhost; hosted capture
(Webhook.site, Hookdeck) stores payloads on someone else's server;
provider CLIs (Stripe, Shopify) work for one ecosystem. webhook-replay-kit
is offline-first and cross-provider: the deliverable is a redacted,
re-signed fixture file in your repo that CI can replay deterministically,
including duplicate delivery. Other tools in this space exist (for example
hookbench); this one focuses on the commit-safe fixture format, provider
modules with golden test vectors, and pytest export.

## Roadmap

See [ROADMAP.md](ROADMAP.md). Contributing: [CONTRIBUTING.md](CONTRIBUTING.md) — provider modules, redaction rules and exporters are deliberately small, well-bounded contributions with golden test vectors.

## License

[MIT](LICENSE)
