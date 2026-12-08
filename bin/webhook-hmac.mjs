#!/usr/bin/env node
import fs from 'node:fs';
import { verifyWebhookHmac, buildN8nCodeNode } from '../src/index.mjs';

const args = process.argv.slice(2);
const getArg = (flag, def = '') => {
  const i = args.indexOf(flag);
  return i !== -1 && args[i + 1] ? args[i + 1] : def;
};

if (args.includes('--help') || !args.length) {
  console.log(`Usage:
  webhook-hmac --provider stripe|shopify|github|generic --secret <sec> --file <raw.json> [--header <sig>] [--tolerance 300]
  webhook-hmac --n8n stripe|shopify|github`);
  process.exit(0);
}

if (args.includes('--n8n')) {
  console.log(buildN8nCodeNode(getArg('--n8n', 'stripe'), Number(getArg('--tolerance', '300'))));
  process.exit(0);
}

const file = getArg('--file');
const body = file ? fs.readFileSync(file) : fs.readFileSync(0);
const res = verifyWebhookHmac({
  provider: getArg('--provider', 'stripe'),
  secret: getArg('--secret', process.env.WEBHOOK_SECRET || ''),
  header: getArg('--header', ''),
  toleranceSec: Number(getArg('--tolerance', '300')),
  body
});
console.log(JSON.stringify(res, null, 2));
process.exit(res.ok ? 0 : 1);
