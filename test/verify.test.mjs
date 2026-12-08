import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { verifyWebhookHmac, buildN8nCodeNode } from '../src/index.mjs';

const rawPretty = '{\n  "id": "evt_1Qdemo000147",\n  "amount": 2900\n}';
const compact = JSON.stringify(JSON.parse(rawPretty));
const secret = 'whsec_test_12345';
const ts = 1733420400;
const stripeSig = `t=${ts},v1=${crypto.createHmac('sha256', secret).update(`${ts}.${rawPretty}`).digest('hex')}`;

test('verifies valid Stripe signature over raw bytes', () => {
  const res = verifyWebhookHmac({ provider: 'stripe', secret, body: rawPretty, header: stripeSig, toleranceSec: 300, nowSec: ts + 10 });
  assert.equal(res.ok, true);
});

test('diagnoses n8n parsed-JSON re-serialization bug', () => {
  const res = verifyWebhookHmac({ provider: 'stripe', secret, body: compact, header: stripeSig, toleranceSec: 300, nowSec: ts + 10 });
  assert.equal(res.ok, false);
  assert.equal(res.reserializedTrap, true);
  assert.ok(res.findings.some(f => f.code === 'N8N_PARSED_JSON_MISMATCH'));
});

test('flags Stripe replay window exceeded', () => {
  const res = verifyWebhookHmac({ provider: 'stripe', secret, body: rawPretty, header: stripeSig, toleranceSec: 300, nowSec: ts + 900 });
  assert.ok(res.findings.some(f => f.code === 'REPLAY_WINDOW_EXCEEDED'));
});

test('verifies Shopify Base64 and GitHub sha256=hex signatures', () => {
  const body = '{"order":42}';
  const shSig = crypto.createHmac('sha256', 'shpss_demo').update(body).digest('base64');
  assert.equal(verifyWebhookHmac({ provider: 'shopify', secret: 'shpss_demo', body, header: shSig }).ok, true);
  const ghSig = 'sha256=' + crypto.createHmac('sha256', 'gh_demo').update(body).digest('hex');
  assert.equal(verifyWebhookHmac({ provider: 'github', secret: 'gh_demo', body, header: ghSig }).ok, true);
});

test('exports constant-time Raw Body n8n Code Node', () => {
  const code = buildN8nCodeNode('stripe', 300);
  assert.ok(code.includes('crypto.timingSafeEqual'));
  assert.ok(code.includes("getBinaryDataBuffer(0, 'data')"));
});
