# webhook-hmac-verifier

Zero-dependency MIT Node.js ES module & CLI to verify **Stripe**, **Shopify**, **GitHub**, and generic **HMAC-SHA256** webhook signatures, diagnose the #1 **n8n parsed-JSON vs. Raw Body** mismatch bug, and export constant-time `crypto.timingSafeEqual` n8n Code Node guards.

- **Live 100% client-side browser tool (zero secret upload):** https://aitoolcast.com/tools/webhook-hmac-verifier/
- **Full technical guide:** https://aitoolcast.com/articles/n8n-webhook-hmac-raw-body-fix/

## Why Valid Webhook Signatures Fail in n8n
Providers sign the exact **raw UTF-8 HTTP request bytes** (including pretty-printed whitespace and newlines). When n8n parses incoming JSON into `$json.body` and a Code node hashes `JSON.stringify($json.body)`, whitespace changes and the SHA-256 digest mismatches—even with the exact right signing secret.

`webhook-hmac-verifier` checks your raw payload in constant time (`crypto.timingSafeEqual`), verifies Stripe's replay timestamp tolerance, and automatically detects if your signature matches the reformatted JSON instead of raw bytes (`N8N_PARSED_JSON_MISMATCH`).

## Quick Start (Node 18+, Zero Dependencies)
```bash
# Run unit tests
npm test

# Verify a saved raw webhook payload
node bin/webhook-hmac.mjs \
  --provider stripe \
  --secret whsec_test_12345 \
  --file ./raw-body.json \
  --header "t=1733420400,v1=..."

# Export a copy-paste constant-time Raw Body n8n Code Node
node bin/webhook-hmac.mjs --n8n stripe
node bin/webhook-hmac.mjs --n8n shopify
node bin/webhook-hmac.mjs --n8n github
```

## Programmatic ES Module API
```js
import { verifyWebhookHmac, buildN8nCodeNode } from './src/index.mjs';

const result = verifyWebhookHmac({
  provider: 'stripe',
  secret: process.env.STRIPE_WEBHOOK_SECRET,
  body: rawBuffer,
  header: req.headers['stripe-signature'],
  toleranceSec: 300
});
console.log(result.ok, result.findings);
```

## Related Free Tools & Reliability Packs (AI Toolcast)
- [Webhook Sequence Fixtures (MIT)](https://github.com/AIToolcast/webhook-sequence-fixtures) — 6 deterministic duplicate, retry, and out-of-order webhook payloads.
- [CSV Preflight Linter (MIT)](https://github.com/AIToolcast/csv-preflight-linter) — catch UTF-8 BOM, shifted columns, leading-zero SKUs, and `>53-bit` IDs before import.
- [n8n Webhook Idempotency Pack ($29)](https://aitoolcast.com/products/n8n-webhook-idempotency-pack/) — drop-in Postgres/Supabase atomic claim, Airtable conflict guard, Google Sheets audit workflows + automated replay tests.
- [Fixed-Price Async n8n & Data Engineering Sprints](https://aitoolcast.com/services/)

## License
MIT
