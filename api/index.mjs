import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import {
  SolanaSpendGuard,
  screenSolanaRecipient,
  loadInMemorySdnDatabase,
  MALICIOUS_DRAINER_ADDRESSES
} from '../lib/solana.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');

function sendJson(res, status, data) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Content-Type'
  });
  res.end(JSON.stringify(data, null, 2));
}

async function readJson(req) {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  return raw ? JSON.parse(raw) : {};
}

export default async function handler(req, res) {
  if (req.method === 'OPTIONS') {
    res.writeHead(204, {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type'
    });
    return res.end();
  }

  const url = new URL(req.url || '/', 'http://localhost');
  if (url.pathname === '/api/health') {
    const db = loadInMemorySdnDatabase(path.join(rootDir, 'data', 'sdn-snapshot.json'));
    return sendJson(res, 200, {
      ok: true,
      service: 'praman-solana-guard',
      sdnEntries: db.count,
      knownDrainers: MALICIOUS_DRAINER_ADDRESSES.size,
      as_of: new Date().toISOString()
    });
  }

  if (url.pathname === '/api/evaluate') {
    const body = req.method === 'POST' ? await readJson(req).catch(() => ({})) : Object.fromEntries(url.searchParams.entries());
    const scenario = String(body.scenario || '').toLowerCase();
    const db = loadInMemorySdnDatabase(path.join(rootDir, 'data', 'sdn-snapshot.json'));

    let recipient = String(body.recipient || body.recipientPubkey || '').trim();
    let amountSol = Number(body.amountSol ?? body.amount ?? 0.001);
    let maxSingleSol = Number(body.maxSingleSol ?? 5);
    let entityName = String(body.entityName || '').trim();
    let flags = [];

    if (!recipient) {
      if (scenario === 'drainer') {
        recipient = 'FnvLGtucz4E1ppJHRTev6Qv4X7g8Pw6WPStHCcbAKbfx';
        flags.push('MALICIOUS_DRAINER_ADDRESS', 'WEB3JS_1_95_6_SUPPLY_CHAIN_EXFIL');
      } else if (scenario === 'ofac') {
        recipient = '7GTVpjxQZqS7F5t3dR5WQvT6X3M1pD4g6qN4n5yVKDbT';
        entityName = entityName || 'Lazarus Group';
        flags.push('OFAC_SDN_MATCH');
      } else if (scenario === 'token2022') {
        recipient = '7GTVpjxQZqS7F5t3dR5WQvT6X3M1pD4g6qN4n5yVKDbT';
        flags.push('TOKEN_2022_PERMANENT_DELEGATE_TLV_12');
      } else if (scenario === 'cap') {
        recipient = '7GTVpjxQZqS7F5t3dR5WQvT6X3M1pD4g6qN4n5yVKDbT';
        amountSol = 12;
        flags.push('SINGLE_SPEND_CAP_EXCEEDED');
      } else {
        recipient = '7GTVpjxQZqS7F5t3dR5WQvT6X3M1pD4g6qN4n5yVKDbT';
      }
    }

    const base58Re = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;
    if (!base58Re.test(recipient)) {
      return sendJson(res, 200, {
        ok: false,
        verdict: 'HALTED',
        cleared: false,
        reason: 'INVALID_SOLANA_PUBKEY',
        recipient,
        sdnEntriesScreened: db.count,
        as_of: new Date().toISOString()
      });
    }

    const sdnPath = path.join(rootDir, 'data', 'sdn-snapshot.json');
    const addrScreen = screenSolanaRecipient(recipient, { sdnSnapshotPath: sdnPath });
    const entityScreen = entityName ? screenSolanaRecipient(entityName, { sdnSnapshotPath: sdnPath }) : { matched: false };
    const maxSessionSol = Number(body.maxSessionSol ?? 10);
    const guard = new SolanaSpendGuard({
      maxSingleSpend: { SOL: maxSingleSol, USDC: 500 },
      maxSessionSpend: { SOL: maxSessionSol, USDC: 2000 },
      sdnSnapshotPath: sdnPath
    });

    if (MALICIOUS_DRAINER_ADDRESSES.has(recipient)) {
      flags.push('MALICIOUS_DRAINER_ADDRESS');
    }
    if (addrScreen.matched || entityScreen.matched) {
      flags.push('OFAC_SANCTIONS_BLOCK');
    }
    if (amountSol > guard.maxSingleSpend.SOL) {
      flags.push('SINGLE_SPEND_CAP_EXCEEDED');
    }

    flags = [...new Set(flags)];
    const cleared = flags.length === 0;
    const certHash = '0x' + crypto.createHash('sha256').update(JSON.stringify({ recipient, amountSol, maxSingleSol, flags, cleared })).digest('hex');

    return sendJson(res, 200, {
      ok: true,
      service: 'praman-solana-guard',
      verdict: cleared ? 'APPROVED' : 'HALTED',
      cleared,
      recipient,
      amountSol,
      maxSingleSol,
      flags,
      sdnEntriesScreened: db.count,
      guardConfig: { maxSingleSpend: guard.maxSingleSpend, maxSessionSpend: guard.maxSessionSpend },
      devnetReferenceTx: 'https://solscan.io/tx/4ZBB3waxEuQ5QqQrbfE1HCvNgANepswfHEXXyhGQKZ9QT8gstpKe8AgsFEusgLJ7sbYM7xGagHcTnPBCszfjx1yg?cluster=devnet',
      certHash,
      summary: cleared
        ? `APPROVED: Recipient ${recipient} (${amountSol} SOL) cleared ${db.count.toLocaleString()} US Treasury SDN/CMIC records, drainer filter, and spend cap (${maxSingleSol} SOL).`
        : `HALTED BEFORE SIGNING: Blocked ${recipient} on ${flags.join(', ')}.`,
      as_of: new Date().toISOString()
    });
  }

  if (url.pathname === '/api/telegraph-receipts') {
    const p = path.join(rootDir, 'data', 'escrow-receipts.json');
    if (fs.existsSync(p)) return sendJson(res, 200, JSON.parse(fs.readFileSync(p, 'utf8')));
    return sendJson(res, 200, { ok: true, receipts: [] });
  }

  return sendJson(res, 404, { error: `Unknown path: ${url.pathname}` });
}
