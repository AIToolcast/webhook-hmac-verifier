import crypto from 'node:crypto';

export function constantTimeEqual(a, b) {
  const ba = Buffer.from(String(a || ''), 'utf8');
  const bb = Buffer.from(String(b || ''), 'utf8');
  if (!ba.length || ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

export function computeHmac(secret, payload) {
  const h = crypto.createHmac('sha256', String(secret));
  if (Buffer.isBuffer(payload)) h.update(payload);
  else h.update(String(payload), 'utf8');
  const raw = h.digest();
  return { hex: raw.toString('hex'), base64: raw.toString('base64') };
}

export function verifyWebhookHmac({ provider = 'stripe', secret = '', body = '', header = '', toleranceSec = 300, nowSec = Math.floor(Date.now() / 1000) } = {}) {
  const rawBuf = Buffer.isBuffer(body) ? body : Buffer.from(String(body), 'utf8');
  const bodyStr = rawBuf.toString('utf8');
  const trimmedHeader = String(header || '').trim();
  const findings = [];

  if (!secret) {
    findings.push({ severity: 'error', code: 'MISSING_SECRET', message: 'Signing secret is required.' });
    return { ok: false, provider, bodyBytes: rawBuf.length, hex: '', base64: '', expectedHeader: '', findings };
  }

  let timestamp = null;
  let stripeV1s = [];
  let signedBuf = rawBuf;

  if (provider === 'stripe') {
    for (const part of trimmedHeader.split(',').map(s => s.trim()).filter(Boolean)) {
      const idx = part.indexOf('=');
      if (idx === -1) continue;
      const k = part.slice(0, idx).trim();
      const v = part.slice(idx + 1).trim();
      if (k === 't' && /^\d+$/.test(v)) timestamp = Number(v);
      if (k === 'v1' && v) stripeV1s.push(v.toLowerCase());
    }
    const ts = timestamp !== null ? timestamp : nowSec;
    signedBuf = Buffer.concat([Buffer.from(`${ts}.`, 'utf8'), rawBuf]);
    if (timestamp !== null && toleranceSec > 0 && Math.abs(nowSec - timestamp) > toleranceSec) {
      findings.push({ severity: 'warning', code: 'REPLAY_WINDOW_EXCEEDED', message: `Timestamp t=${timestamp} exceeds ${toleranceSec}s tolerance.` });
    } else if (trimmedHeader && timestamp === null) {
      findings.push({ severity: 'error', code: 'MISSING_STRIPE_TIMESTAMP', message: 'Stripe-Signature missing numeric t=<unix_seconds>.' });
    }
  }

  const { hex, base64 } = computeHmac(secret, signedBuf);
  const expectedHeader = provider === 'stripe'
    ? `t=${timestamp !== null ? timestamp : nowSec},v1=${hex}`
    : provider === 'shopify' ? base64
    : provider === 'github' ? `sha256=${hex}` : hex;

  let matched = false;
  if (provider === 'stripe') {
    matched = stripeV1s.some(sig => constantTimeEqual(sig, hex));
  } else if (provider === 'shopify') {
    matched = constantTimeEqual(trimmedHeader, base64);
  } else if (provider === 'github') {
    matched = constantTimeEqual(trimmedHeader.toLowerCase(), `sha256=${hex}`);
  } else {
    const clean = trimmedHeader.replace(/^sha256=/i, '');
    matched = constantTimeEqual(clean.toLowerCase(), hex) || constantTimeEqual(clean, base64);
  }

  let reserializedTrap = false;
  if (!matched && trimmedHeader && bodyStr.trim().startsWith('{')) {
    try {
      const parsed = JSON.parse(bodyStr);
      for (const variant of [JSON.stringify(parsed), JSON.stringify(parsed, null, 2)]) {
        if (variant === bodyStr) continue;
        const cand = provider === 'stripe' && timestamp !== null ? `${timestamp}.${variant}` : variant;
        const alt = computeHmac(secret, cand);
        const hit = provider === 'stripe' ? stripeV1s.some(s => constantTimeEqual(s, alt.hex))
          : provider === 'shopify' ? constantTimeEqual(trimmedHeader, alt.base64)
          : provider === 'github' ? constantTimeEqual(trimmedHeader.toLowerCase(), `sha256=${alt.hex}`)
          : constantTimeEqual(trimmedHeader.replace(/^sha256=/i, '').toLowerCase(), alt.hex) || constantTimeEqual(trimmedHeader.replace(/^sha256=/i, ''), alt.base64);
        if (hit) {
          reserializedTrap = true;
          findings.push({ severity: 'error', code: 'N8N_PARSED_JSON_MISMATCH', message: 'Signature matches reformatted JSON, not raw bytes. Enable Webhook -> Options -> Raw Body in n8n.' });
          break;
        }
      }
    } catch {}
  }

  if (matched) findings.unshift({ severity: 'ok', code: 'SIGNATURE_VALID', message: `Constant-time HMAC-SHA256 verified (${rawBuf.length} raw bytes).` });
  else if (!reserializedTrap && !findings.some(f => f.severity === 'error')) {
    findings.push({ severity: 'error', code: 'SIGNATURE_MISMATCH', message: 'HMAC-SHA256 digest mismatch.' });
  }

  return { ok: matched && !findings.some(f => f.severity === 'error'), provider, bodyBytes: rawBuf.length, hex, base64, expectedHeader, timestamp, reserializedTrap, findings };
}

export function buildN8nCodeNode(provider = 'stripe', toleranceSec = 300) {
  if (provider === 'shopify') {
    return [
      "// n8n Code Node (Run Once for All Items) — Shopify HMAC-SHA256 Guard",
      "// Prerequisite: Webhook Node -> Add Option -> Raw Body = ON",
      "const crypto = require('crypto');",
      "const rawBuf = await this.helpers.getBinaryDataBuffer(0, 'data');",
      "const got = $input.first().json.headers?.['x-shopify-hmac-sha256'] || '';",
      "const expected = crypto.createHmac('sha256', $env.SHOPIFY_WEBHOOK_SECRET).update(rawBuf).digest('base64');",
      "if (Buffer.byteLength(got) !== Buffer.byteLength(expected) || !crypto.timingSafeEqual(Buffer.from(got), Buffer.from(expected))) throw new Error('Invalid Shopify HMAC');",
      "return [{ json: JSON.parse(rawBuf.toString('utf8')), pairedItem: { item: 0 } }];"
    ].join('\n');
  }
  if (provider === 'github') {
    return [
      "// n8n Code Node (Run Once for All Items) — GitHub X-Hub-Signature-256 Guard",
      "// Prerequisite: Webhook Node -> Add Option -> Raw Body = ON",
      "const crypto = require('crypto');",
      "const rawBuf = await this.helpers.getBinaryDataBuffer(0, 'data');",
      "const got = $input.first().json.headers?.['x-hub-signature-256'] || '';",
      "const expected = 'sha256=' + crypto.createHmac('sha256', $env.GITHUB_WEBHOOK_SECRET).update(rawBuf).digest('hex');",
      "if (Buffer.byteLength(got) !== Buffer.byteLength(expected) || !crypto.timingSafeEqual(Buffer.from(got), Buffer.from(expected))) throw new Error('Invalid GitHub HMAC');",
      "return [{ json: JSON.parse(rawBuf.toString('utf8')), pairedItem: { item: 0 } }];"
    ].join('\n');
  }
  return [
    "// n8n Code Node (Run Once for All Items) — Stripe HMAC-SHA256 + Replay Guard",
    "// Prerequisite: Webhook Node -> Add Option -> Raw Body = ON",
    "const crypto = require('crypto');",
    `const TOLERANCE_SEC = ${Number(toleranceSec) || 300};`,
    "const item = $input.first();",
    "const rawBuf = await this.helpers.getBinaryDataBuffer(0, 'data');",
    "const parts = Object.fromEntries((item.json.headers?.['stripe-signature'] || '').split(',').map(p => p.split('=')));",
    "const ts = Number(parts.t);",
    "if (!ts || !parts.v1) throw new Error('Missing Stripe-Signature t or v1');",
    "if (Math.abs(Math.floor(Date.now() / 1000) - ts) > TOLERANCE_SEC) throw new Error('Timestamp outside replay window');",
    "const expected = crypto.createHmac('sha256', $env.STRIPE_WEBHOOK_SECRET).update(`${ts}.`).update(rawBuf).digest('hex');",
    "if (Buffer.byteLength(parts.v1) !== Buffer.byteLength(expected) || !crypto.timingSafeEqual(Buffer.from(parts.v1), Buffer.from(expected))) throw new Error('Invalid Stripe HMAC');",
    "return [{ json: JSON.parse(rawBuf.toString('utf8')), pairedItem: { item: 0 } }];"
  ].join('\n');
}
