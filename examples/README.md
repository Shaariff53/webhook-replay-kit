# Examples

Synthetic fixtures (fake data, signed with the demo secret
`demo-test-secret` — never use it for anything real):

- `generic-ping.json` — generic `ping`
- `github-push.json` — GitHub `push`
- `github-pull-request.json` — GitHub `pull_request`
- `shopify-order-created.json` — Shopify `orders/create`
- `stripe-payment-intent.json` — Stripe `payment_intent.succeeded`

Try them:

```bash
export DEMO_SECRET="demo-test-secret"
webhook-replay inspect examples/shopify-order-created.json
webhook-replay verify examples/shopify-order-created.json --secret-env DEMO_SECRET
webhook-replay verify examples/github-pull-request.json --secret-env DEMO_SECRET
webhook-replay verify examples/stripe-payment-intent.json --secret-env DEMO_SECRET
```
