# Changelog

## Unreleased
- Slack `X-Slack-Request-Timestamp` is now stored alongside
  `X-Slack-Signature` by `create`/`sign`, read back by `verify` (missing or
  non-integer values fail clearly), and refreshed as a matching pair when
  replay re-signs with `--secret-env`. Contributed by @wuqi296441342 in
  #16, closing #14. Test suite: 44 tests.
- New `scripts/scan_fixtures.py` (standard library only) scans fixture JSON
  for unredacted secret-looking headers, fields, token prefixes and
  high-entropy strings, supports `--allow` allowlisting, never prints
  secret values, and exits 0/1/2 for clean/findings/usage errors.
  Contributed by @SARTH-SINGH in #13, closing #5.
- Synthetic fixture gallery under `examples/` (generic ping, GitHub pull
  request, Stripe payment intent) signed with a demo secret, with tests
  verifying every example loads and verifies. Contributed by @SARTH-SINGH
  in #12, closing #4.
- Slack v0 signing provider (`X-Slack-Signature`, HMAC-SHA256 over
  `v0:<timestamp>:<raw body>`) with golden-vector tests; verification
  refuses a missing timestamp. Contributed by @SARTH-SINGH in #11,
  closing #1.
- Linear signing provider (`Linear-Signature`, HMAC-SHA256 hex over the
  raw body) with golden-vector tests. Contributed by @SARTH-SINGH in #9,
  closing #7.
- `replay` now supports repeatable `--assert-json PATH=VALUE` response
  assertions (dot-separated keys, array indexes, typed JSON values), with
  path-focused failure output that never prints actual response values.
  Contributed by @marcelobregoli in #6, closing #3. Test suite: 33 tests.

## 0.1.0 — 2026-12-27
First release: capture, redact, sign/verify (generic, GitHub, Shopify,
Stripe), replay with duplicate-delivery idempotency checks, inspect, and
pytest export. Standard library only; 27 tests.
