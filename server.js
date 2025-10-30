// Milestone 0: Node.js GUN relay scaffold with CORS and NIP-11-like info
import 'dotenv/config';
// Run: npm start

import express from 'express';
import { verifyEvent, getEventHash } from 'nostr-tools';
import http from 'http';
import cors from 'cors';
import Gun from 'gun';
import 'gun/sea.js';
import 'gun/lib/radix.js';
import 'gun/lib/radisk.js';
import 'gun/lib/store.js';
import 'gun/lib/rindexed.js';
import fs from 'fs';
import path from 'path';
import { createRequire } from 'module';
const require = createRequire(import.meta.url);
const { Server: WebSocketServer } = require('ws');
import crypto from 'crypto';

const PORT = process.env.PORT ? Number(process.env.PORT) : 7000;
const HOST = process.env.HOST || '0.0.0.0';
const RELAY_NAME = process.env.RELAY_NAME || 'gun-relay';
const RELAY_DESC = process.env.RELAY_DESC || 'GUN-only relay (Milestone 1: limits, metrics, expirations)';
const RELAY_URL = process.env.RELAY_URL || `ws://localhost:${PORT}/gun`;
const NOSTR_WS_PORT = process.env.NOSTR_WS_PORT ? Number(process.env.NOSTR_WS_PORT) : 7400;
const ALLOW_ORIGINS = (process.env.ALLOW_ORIGINS || '*')
  .split(',')
  .map(s => s.trim())
  .filter(Boolean);
// M3 policy & admission
const AUTHOR_WHITELIST = (process.env.AUTHOR_WHITELIST || '').split(',').map(s => s.trim()).filter(Boolean);
const AUTHOR_BLACKLIST = (process.env.AUTHOR_BLACKLIST || '').split(',').map(s => s.trim()).filter(Boolean);
const REJECT_FUTURE_SECONDS = Number(process.env.REJECT_FUTURE_SECONDS || 1800);

// Milestone 1 limits (basic, global)
const LIMITS = {
  messagesPerSec: Number(process.env.MESSAGES_PER_SEC || 50),
  subscriptionsPerMin: Number(process.env.SUBSCRIPTIONS_PER_MIN || 0), // not enforced strictly in M1
  maxEventBytes: Number(process.env.MAX_EVENT_BYTES || 131072),
  maxWsMessageBytes: Number(process.env.MAX_WS_MESSAGE_BYTES || 131072)
};

// Observability counters
const METRICS = {
  startTime: Date.now(),
  connections: 0,
  disconnections: 0,
  in_messages: 0,
  in_puts: 0,
  in_gets: 0,
  dropped_oversize: 0,
  dropped_ratelimit: 0,
  rejected_future: 0,
  rejected_author_deny: 0,
  rejected_author_not_whitelisted: 0,
  per_pubkey_limited: 0
};

let bucketCount = 0;
let lastBucketTs = Math.floor(Date.now() / 1000);
const PER_PUBKEY_RPS = Number(process.env.PER_PUBKEY_RPS || 10);
const perKeyRate = new Map(); // pubkey -> {ts, count}

function nodeToEvent(node, cb) {
  try {
    if (!node) return cb(undefined);
    if (node.raw) {
      try { return cb(JSON.parse(node.raw)); } catch {}
    }
    if (node.blob) {
      try { return cb(JSON.parse(node.blob)); } catch {}
    }
    if (node.blob$) {
      let comp;
      try { comp = typeof node.blob$ === 'string' ? JSON.parse(node.blob$) : node.blob$; } catch {}
      if (!comp || typeof comp !== 'object') return cb(undefined);
      return resolveCompactEvent(comp, cb);
    }
    if (typeof node === 'object' && node.id && node.pubkey) return cb(node);
    return cb(undefined);
  } catch { cb(undefined); }
}

function normHashtag(s) {
  try { return String(s).toLowerCase().replace(/^[#]+/, '').slice(0, 64); } catch { return ''; }
}
function tokenizeContent(s) {
  try {
    const t = String(s).toLowerCase().split(/[^a-z0-9_]+/g).filter(w => w && w.length >= 2 && w.length <= 32);
    return Array.from(new Set(t)).slice(0, 50);
  } catch { return []; }
}

function indexEventExtras(evt) {
  try {
    const ts = evt.created_at;
    const evId = evt.id;
    const byTag = ns.get('by_tag');
    if (Array.isArray(evt.tags)) {
      for (const t of evt.tags) {
        if (!Array.isArray(t) || t.length < 2) continue;
        const k = t[0];
        const v = t[1];
        if (k === 'p') byTag.get('p').get(v).get(ts).put({ ref: evId });
        else if (k === 'e') byTag.get('e').get(v).get(ts).put({ ref: evId });
        else if (k === 't') byTag.get('t').get(normHashtag(v)).get(ts).put({ ref: evId });
      }
    }
    if (evt.content) {
      const toks = tokenizeContent(evt.content);
      const idx = ns.get('idx').get('token');
      for (const tok of toks) {
        idx.get(tok).get(ts).put({ ref: evId });
      }
    }
  } catch {}
}

// ------------------------
// NIP-65: Relay Directory (kind 10002)
// ------------------------
function normalizeRelayUrl(u) {
  try {
    const url = new URL(u);
    const proto = url.protocol.toLowerCase();
    if (proto !== 'ws:' && proto !== 'wss:') return null;
    url.hash = '';
    return `${proto}//${url.host}${url.pathname}`.replace(/\/$/, '');
  } catch { return null; }
}

function indexRelayListEvent(evt) {
  try {
    if (evt.kind !== 10002) return;
    const ts = Number(evt.created_at) || Date.now()/1000|0;
    const rl = ns.get('relaylist').get(evt.pubkey);
    const tags = Array.isArray(evt.tags) ? evt.tags : [];
    for (const t of tags) {
      if (!Array.isArray(t) || t[0] !== 'r' || !t[1]) continue;
      const url = normalizeRelayUrl(t[1]);
      if (!url) continue;
      const rw = (t[2] || '').toLowerCase();
      const read = rw.includes('read') || !rw;
      const write = rw.includes('write') || !rw;
      rl.get(url).put({ read, write, at: ts });
      // Seed health entry
      ns.get('relays').get(url).not((_) => {
        ns.get('relays').get(url).put({ ok: false, failures: 0 });
      });
    }
  } catch {}
}

async function healthCheckRelay(url) {
  try {
    // Try to fetch info doc; if not available, consider WS TCP handshake later (out of scope)
    const httpUrl = url.replace(/^ws(s)?:\/\//, 'http$1://');
    const infoUrl = `${httpUrl.replace(/\/$/, '')}/.well-known/relay.json`;
    const t0 = Date.now();
    const resp = await fetch(infoUrl, { method: 'GET', headers: { 'accept': 'application/json' } });
    const latency = Date.now() - t0;
    const ok = resp.ok;
    let infodoc = undefined;
    if (ok) { try { infodoc = await resp.json(); } catch {} }
    ns.get('relays').get(url).put({ ok, last_ok_ts: ok ? Date.now() : undefined, latency_ms: latency });
    if (!ok) {
      // increment failures (best-effort)
      ns.get('relays').get(url).get('failures').once((n) => {
        const v = Number(n||0) + 1; ns.get('relays').get(url).get('failures').put(v);
      });
    } else if (infodoc) {
      ns.get('relays').get(url).get('infodoc').put(JSON.stringify(infodoc));
    }
  } catch {
    ns.get('relays').get(url).get('failures').once((n) => {
      const v = Number(n||0) + 1; ns.get('relays').get(url).get('failures').put(v);
    });
  }
}

// (moved relaydir and health-check below after app initialization)

// Milestone 2: NIP-05 verification configuration
const NIP05 = {
  mode: (process.env.NIP05_MODE || 'disabled').toLowerCase(), // disabled|passive|enforced
  domainAllow: (process.env.NIP05_DOMAIN_WHITELIST || '').split(',').map(s => s.trim()).filter(Boolean),
  domainDeny: (process.env.NIP05_DOMAIN_BLACKLIST || '').split(',').map(s => s.trim()).filter(Boolean),
  ttlMs: Number(process.env.NIP05_VERIFY_TTL_SECONDS || (7 * 24 * 60 * 60)) * 1000
};

const nip05Cache = new Map(); // pubkey -> {ok, until, id:"name@domain"}

function parseNip05Identifier(nip05) {
  if (typeof nip05 !== 'string') return null;
  const s = nip05.trim();
  const at = s.indexOf('@');
  if (at <= 0 || at === s.length - 1) return null;
  const name = s.slice(0, at);
  const domain = s.slice(at + 1).toLowerCase();
  if (!name || !domain) return null;
  return { name, domain, id: `${name}@${domain}` };
}

async function verifyNip05(pubkey, identifier) {
  try {
    if (!identifier) return { ok: false };
    const { name, domain, id } = identifier;
    if (NIP05.domainDeny.includes(domain)) return { ok: false };
    if (NIP05.domainAllow.length && !NIP05.domainAllow.includes(domain)) return { ok: false };
    const url = `https://${domain}/.well-known/nostr.json?name=${encodeURIComponent(name)}`;
    const resp = await fetch(url, { headers: { 'accept': 'application/json' } });
    if (!resp.ok) return { ok: false };
    const data = await resp.json();
    const found = data && data.names && typeof data.names[name] === 'string' ? data.names[name].toLowerCase() : null;
    const ok = found === pubkey.toLowerCase();
    const until = Date.now() + NIP05.ttlMs;
    nip05Cache.set(pubkey, { ok, until, id });
    return { ok };
  } catch {
    return { ok: false };
  }
}

function isNip05Verified(pubkey) {
  const rec = nip05Cache.get(pubkey);
  if (!rec) return false;
  if (rec.until < Date.now()) { nip05Cache.delete(pubkey); return false; }
  return !!rec.ok;
}

// Milestone 2: Pay-to-relay scaffolding
const PAY = {
  enabled: String(process.env.PAY_ENABLED || 'false').toLowerCase() === 'true',
  processor: process.env.PAY_PROCESSOR || 'none', // LNBits|ClnRest|none
  admission_cost: Number(process.env.PAY_ADMISSION_COST || 0),
  cost_per_event: Number(process.env.PAY_COST_PER_EVENT || 0)
};
const paidAuthors = new Set(); // DEV ONLY: in-memory admission allow list
const pendingInvoices = new Map(); // payment_hash -> pubkey
const LNBITS = {
  url: process.env.LNBITS_URL || '',
  apiKey: process.env.LNBITS_API_KEY || ''
};
const CLN = {
  url: process.env.CLN_URL || '',
  rune: process.env.CLN_RUNE || '',
  invoicePath: process.env.CLN_INVOICE_PATH || '/v1/invoice',
  lookupByLabelPath: process.env.CLN_LOOKUP_BY_LABEL_PATH || '/v1/invoice/{label}',
  lookupByHashPath: process.env.CLN_LOOKUP_BY_HASH_PATH || '/v1/pay/{hash}'
};
const pendingLabels = new Map(); // label -> pubkey

const app = express();
app.use(express.json({ limit: '256kb' }));
// Simple request id
let reqSeq = 0;
app.use((req, _res, next) => { req.reqId = (++reqSeq).toString(36) + '-' + Date.now().toString(36); next(); });

// CORS
app.use(cors({
  origin: (origin, cb) => {
    if (!origin || ALLOW_ORIGINS.includes('*') || ALLOW_ORIGINS.includes(origin)) return cb(null, true);
    return cb(null, false);
  },
  credentials: false
}));

// Static client files
app.use(express.static('public'));

// Relay info document (NIP-11-like)
app.get('/.well-known/relay.json', (_req, res) => {
  res.type('application/json').send({
    name: RELAY_NAME,
    description: RELAY_DESC,
    software: 'gun-relay-m0',
    version: '0.1.0',
    pubkey: undefined,
    contact: undefined,
    supported_nips: [1, 11, 12, 15, 16, 20, 22, 28, 33, 40, 42],
    limitations: {
      max_event_bytes: LIMITS.maxEventBytes,
      max_ws_message_bytes: LIMITS.maxWsMessageBytes,
      message_rate: LIMITS.messagesPerSec,
      subscriptions_per_min: LIMITS.subscriptionsPerMin || 'unlimited'
    },
    pay_to_relay: PAY.enabled ? { processor: PAY.processor, admission_cost: PAY.admission_cost, cost_per_event: PAY.cost_per_event } : undefined,
    url: RELAY_URL
  });
});

// Health
app.get('/healthz', (_req, res) => res.status(200).send('ok'));
let READY = false;
app.get('/ready', (_req, res) => res.status(READY ? 200 : 503).send(READY ? 'ready' : 'not_ready'));

// Structured logging helper
function log(level, msg, meta) {
  try {
    const entry = { t: new Date().toISOString(), level, msg, ...(meta || {}) };
    console.log(JSON.stringify(entry));
  } catch (e) { console.log(`[${level}] ${msg}`); }
}

// Attach GUN (mounted at /gun)
app.use(Gun.serve);
const server = http.createServer(app);

// Nostr WS compatibility shim on dedicated port to avoid conflicts with Gun
const wsHttp = http.createServer((req, res) => {
  try {
    res.writeHead(200, { 'content-type': 'text/plain' });
    res.end('nostr ws endpoint\n');
  } catch {}
});
wsHttp.listen(NOSTR_WS_PORT, HOST, () => {
  log('info', 'nostr_ws_listening', { host: HOST, port: NOSTR_WS_PORT });
});
const wss = new WebSocketServer({ noServer: true });
wss.on('error', (e) => log('error', 'nostr_ws_error', { err: String(e) }));
wsHttp.on('upgrade', (req, socket, head) => {
  try {
    wss.handleUpgrade(req, socket, head, (ws) => {
      log('info', 'nostr_ws_upgrade_ok');
      wss.emit('connection', ws, req);
    });
  } catch (e) {
    log('error', 'nostr_ws_upgrade_error', { err: String(e) });
    try { socket.destroy(); } catch {}
  }
});

// GUN instance with radisk + axe
// Note: In production, terminate TLS at a reverse proxy (Caddy/Nginx) and use WSS.
// Peers can be configured later via env.
const PEERS = (process.env.GUN_PEERS || '').split(',').map(s => s.trim()).filter(Boolean);
const gun = Gun({
  web: server,
  radisk: true,
  axe: true,
  peers: PEERS.length ? PEERS : undefined
});

// ------------------------
// String Interning (SIDs)
// ------------------------
// Configuration
const INTERN = {
  enabled: String(process.env.INTERN_ENABLED || 'false').toLowerCase() === 'true',
  keepRaw: String(process.env.INTERN_KEEP_RAW || 'true').toLowerCase() === 'true',
  lruSize: Number(process.env.INTERN_LRU_SIZE || 50000)
};

// LRU caches using Map iteration order
const sidByStr = new Map(); // string -> sid
const strBySid = new Map(); // sid -> string
function lruGet(map, key) {
  if (!map.has(key)) return undefined;
  const val = map.get(key);
  map.delete(key);
  map.set(key, val);
  return val;
}
function lruSet(map, key, val, max) {
  if (map.has(key)) map.delete(key);
  map.set(key, val);
  if (map.size > max) {
    const first = map.keys().next().value;
    map.delete(first);
  }
}

// Namespace handles
const ns = gun.get('nostr:v1');
const dictNS = ns.get('dict').get('str');

function sidForString(str) {
  // Stable short ID from hash (low collision risk). Prefix with 's' to avoid numeric-only keys.
  try {
    const h = crypto.createHash('sha1').update(String(str)).digest('base64url');
    return 's' + h.slice(0, 12);
  } catch {
    // Fallback to base36 of timestamp
    return 's' + (Date.now().toString(36) + Math.random().toString(36).slice(2, 6)).slice(0, 12);
  }
}

function internString(str) {
  if (!INTERN.enabled) return { sid: null, fromCache: true };
  const existing = lruGet(sidByStr, str);
  if (existing) return { sid: existing, fromCache: true };
  const sid = sidForString(str);
  lruSet(sidByStr, str, sid, INTERN.lruSize);
  lruSet(strBySid, sid, str, INTERN.lruSize);
  try { dictNS.get(sid).put({ s: str }); } catch {}
  return { sid, fromCache: false };
}

function resolveSid(sid, cb) {
  const cached = lruGet(strBySid, sid);
  if (cached) return cb(cached, true);
  try {
    dictNS.get(sid).once((rec) => {
      const s = rec && rec.s ? String(rec.s) : undefined;
      if (s) {
        lruSet(strBySid, sid, s, INTERN.lruSize);
        lruSet(sidByStr, s, sid, INTERN.lruSize);
      }
      cb(s, false);
    });
  } catch { cb(undefined, false); }
}

function compactEvent(evt) {
  if (!INTERN.enabled || !evt || typeof evt !== 'object') return null;
  try {
    const out = { ...evt };
    // pubkey
    if (out.pubkey) {
      const { sid } = internString(out.pubkey);
      if (sid) out.pubkey$ = sid;
    }
    // tags
    if (Array.isArray(out.tags)) {
      const t2 = [];
      for (const t of out.tags) {
        if (!Array.isArray(t) || t.length < 2) { t2.push(t); continue; }
        const k = t[0];
        if (k === 'p' || k === 'e' || k === 'd' || k === 't' || k === 'r') {
          const { sid } = internString(t[1]);
          if (sid) {
            t2.push([k + '$', sid, ...t.slice(2)]);
            continue;
          }
        }
        t2.push(t);
      }
      out.tags$ = t2;
    }
    // leave content unchanged for now
    return out;
  } catch { return null; }
}

function resolveCompactEvent(comp, cb) {
  try {
    const evt = { ...comp };
    const tasks = [];

    // Resolve pubkey$
    if (evt.pubkey$ && typeof evt.pubkey$ === 'string') {
      tasks.push((next) => resolveSid(evt.pubkey$, (s) => { if (s) evt.pubkey = s; delete evt.pubkey$; next(); }));
    }

    // Resolve tags$
    if (Array.isArray(evt.tags$)) {
      const resolved = [];
      for (const t of evt.tags$) {
        if (Array.isArray(t) && typeof t[0] === 'string' && t[0].endsWith('$') && typeof t[1] === 'string') {
          const base = t[0].slice(0, -1);
          const sid = t[1];
          tasks.push((next) => resolveSid(sid, (s) => { resolved.push([base, s, ...t.slice(2)]); next(); }));
        } else {
          resolved.push(t);
        }
      }
      evt.tags = resolved;
      delete evt.tags$;
    }

    // Run tasks then callback
    if (!tasks.length) return cb(evt);
    let i = 0;
    const next = () => { i++; if (i >= tasks.length) cb(evt); };
    for (const f of tasks) { try { f(next); } catch { next(); } }
  } catch { cb(undefined); }
}

// Metrics endpoint (Prometheus-style)
app.get('/metrics', (_req, res) => {
  res.type('text/plain').send([
    `gun_relay_uptime_seconds ${Math.floor((Date.now() - METRICS.startTime)/1000)}`,
    `gun_relay_connections_total ${METRICS.connections}`,
    `gun_relay_disconnections_total ${METRICS.disconnections}`,
    `gun_relay_in_messages_total ${METRICS.in_messages}`,
    `gun_relay_in_puts_total ${METRICS.in_puts}`,
    `gun_relay_in_gets_total ${METRICS.in_gets}`,
    `gun_relay_dropped_oversize_total ${METRICS.dropped_oversize}`,
    `gun_relay_dropped_ratelimit_total ${METRICS.dropped_ratelimit}`
  ].join('\n'));
});

// Inspect configured peers
app.get('/peers', (_req, res) => {
  res.json({ ok: true, peers: PEERS });
});

// Background: periodically health check a sample of known relays (runs after app init)
setInterval(() => {
  try {
    const urls = new Set();
    ns.get('relaylist').map().once((_, pk) => {
      ns.get('relaylist').get(pk).map().once((__, url) => { if (url) urls.add(url); });
    });
    let count = 0;
    urls.forEach((u) => { if (count < 5) { healthCheckRelay(u); count++; } }); // sample up to 5 per tick
  } catch {}
}, 60 * 1000);

// Relay directory endpoint (requires app to be initialized)
app.get('/relaydir', async (req, res) => {
  try {
    const pubkey = String(req.query.pubkey || '').trim();
    const limit = Math.max(1, Math.min(100, Number(req.query.limit || 20)));
    const requireNips = (req.query.require_nips ? String(req.query.require_nips).split(',').map(n=>Number(n)).filter(Number.isFinite) : []);

    const urlScore = new Map(); // url -> {score, meta}
    function bump(url, w) {
      const r = urlScore.get(url) || { score: 0, meta: {} };
      r.score += w; urlScore.set(url, r);
    }

    const urls = new Set();
    if (pubkey) {
      await new Promise(resolve => {
        ns.get('relaylist').get(pubkey).map().once((val, url) => {
          if (!url || !val) return;
          urls.add(url);
          bump(url, 10);
        });
        setTimeout(resolve, 200);
      });
    } else {
      await new Promise(resolve => {
        ns.get('relaylist').map().once((_, pk) => {
          ns.get('relaylist').get(pk).map().once((val, url) => { if (url && val) { urls.add(url); bump(url, 1); } });
        });
        setTimeout(resolve, 300);
      });
    }

    // Attach health info
    const entries = [];
    await Promise.all(Array.from(urls).map(url => new Promise(resolve => {
      ns.get('relays').get(url).once((h) => {
        const ok = !!(h && h.ok);
        const latency = Number(h && h.latency_ms || 0);
        const lastOk = Number(h && h.last_ok_ts || 0);
        const failures = Number(h && h.failures || 0);
        // Basic ranking: ok first, recent ok, lower failures, lower latency
        const srec = urlScore.get(url) || { score: 0 };
        const score = (srec.score) + (ok ? 100 : 0) + Math.max(0, Math.floor((Date.now() - lastOk)/1000) * -0.01) + Math.max(0, (200 - latency)) - failures*5;
        entries.push({ url, ok, latency_ms: latency, last_ok_ts: lastOk, failures, score });
        resolve();
      });
      setTimeout(resolve, 100);
    })));

    // Filter by required NIPs if we have infodoc
    if (requireNips.length) {
      const out = [];
      for (const e of entries) {
        await new Promise(resolve => {
          ns.get('relays').get(e.url).get('infodoc').once((doc) => {
            try {
              const json = doc ? JSON.parse(doc) : null;
              const supported = Array.isArray(json?.supported_nips) ? new Set(json.supported_nips) : null;
              if (!supported || requireNips.every(n => supported.has(n))) out.push(e);
            } catch { out.push(e); }
            resolve();
          });
          setTimeout(resolve, 50);
        });
      }
      entries.length = 0; entries.push(...out);
    }

    entries.sort((a,b) => b.score - a.score);
    res.json({ ok: true, relays: entries.slice(0, limit) });
  } catch (e) {
    log('error', 'relaydir_error', { err: String(e) });
    res.status(500).json({ error: 'internal_error' });
  }
});

// Observe peer connect/disconnect
gun.on('hi', () => { METRICS.connections++; log('info', 'peer_connected'); });
gun.on('bye', () => { METRICS.disconnections++; log('info', 'peer_disconnected'); });

// Global rate limiting & size caps on inbound messages
gun.on('in', function (msg) {
  try {
    METRICS.in_messages++;
    const nowSec = Math.floor(Date.now() / 1000);
    if (nowSec !== lastBucketTs) { lastBucketTs = nowSec; bucketCount = 0; }

    // Drop if over global messages/sec
    if (LIMITS.messagesPerSec > 0 && bucketCount >= LIMITS.messagesPerSec) {
      METRICS.dropped_ratelimit++;
      return; // do not forward
    }
    // Compute approximate message size
    let size = 0;
    try { size = Buffer.byteLength(JSON.stringify(msg)); } catch {}
    if (LIMITS.maxWsMessageBytes > 0 && size > LIMITS.maxWsMessageBytes) {
      METRICS.dropped_oversize++;
      return;
    }

    // Additional check for put payload size
    if (msg && msg.put) {
      METRICS.in_puts++;
      let putSize = 0;
      try { putSize = Buffer.byteLength(JSON.stringify(msg.put)); } catch {}
      if (LIMITS.maxEventBytes > 0 && putSize > LIMITS.maxEventBytes) {
        METRICS.dropped_oversize++;
        return;
      }
    }
    if (msg && msg.get) METRICS.in_gets++;

    bucketCount++;
  } catch {}
  this.to.next(msg);
});

// Simple expiration janitor for demo feed entries
const FEED_TTL_MS = Number(process.env.FEED_TTL_MS || (7 * 24 * 60 * 60 * 1000)); // 7 days
function runJanitor() {
  try {
    const FEED = ns.get('feed');
    FEED.map().once((data, key) => {
      if (!data || !data.ts) return;
      if (Number(data.ts) + FEED_TTL_MS < Date.now()) {
        // Tombstone by nulling the node
        FEED.get(key).put(null);
      }
    });
  } catch {}
}
setInterval(runJanitor, 60 * 1000); // every minute

// Hydrate paid authors from GUN on startup (best-effort)
function hydratePaidAuthors() {
  try {
    ns.get('pay').get('paid').map().once((flag, pk) => {
      if (flag) paidAuthors.add(pk);
    });
  } catch {}
}
hydratePaidAuthors();

server.listen(PORT, HOST, () => {
  // eslint-disable-next-line no-console
  console.log(`[gun-relay] listening on http://${HOST}:${PORT} (gun at /gun)`);
  READY = true;
});
// Graceful shutdown
function shutdown(sig) {
  log('info', 'shutdown_signal', { sig });
  try { server.close(() => { log('info', 'http_closed'); process.exit(0); }); } catch { process.exit(0); }
  setTimeout(() => process.exit(0), 2000).unref();
}
process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));

// (WS handlers defined below)

function send(ws, msg) { try { ws.send(JSON.stringify(msg)); } catch {} }

function fetchStored(filter, onEvent, onDone) {
  // Very basic filter support: authors, kinds, since, limit
  const authors = Array.isArray(filter.authors) ? new Set(filter.authors) : null;
  const kinds = Array.isArray(filter.kinds) ? new Set(filter.kinds) : null;
  const since = Number(filter.since || 0);
  let remaining = Number(filter.limit || 500);
  // Read by authors then by kinds when provided
  const push = (evt) => {
    if (!evt) return;
    if (authors && !authors.has(evt.pubkey)) return;
    if (kinds && !kinds.has(evt.kind)) return;
    if (evt.created_at < since) return;
    if (remaining <= 0) return;
    remaining--;
    onEvent(evt);
  };
  function loadNodeToEvent(node, cb) {
    try {
      if (!node) return cb(undefined);
      if (node.raw) {
        try { return cb(JSON.parse(node.raw)); } catch {}
      }
      if (node.blob) {
        try { return cb(JSON.parse(node.blob)); } catch {}
      }
      if (node.blob$) {
        // blob$ is already an object or a JSON string?
        let comp;
        try { comp = typeof node.blob$ === 'string' ? JSON.parse(node.blob$) : node.blob$; } catch {}
        if (!comp || typeof comp !== 'object') return cb(undefined);
        // Resolve SIDs back to strings
        return resolveCompactEvent(comp, cb);
      }
      // Some cases store evt directly
      if (typeof node === 'object' && node.id && node.pubkey) return cb(node);
      return cb(undefined);
    } catch { cb(undefined); }
  }
  // If authors specified, walk those indexes; else if kinds specified, walk kinds; else noop.
  if (authors && authors.size) {
    authors.forEach(pk => {
      ns.get('by_pubkey').get(pk).map().once((idx) => {
        if (!idx || !idx.ref) return;
        ns.get('events').get(idx.ref).once((node) => {
          loadNodeToEvent(node, (e) => { if (e) push(e); });
        });
      });
    });
  } else if (kinds && kinds.size) {
    kinds.forEach(k => {
      ns.get('by_kind').get(String(k)).map().once((idx) => {
        if (!idx || !idx.ref) return;
        ns.get('events').get(idx.ref).once((node) => {
          loadNodeToEvent(node, (e) => { if (e) push(e); });
        });
      });
    });
  }
  setTimeout(onDone, 200); // simple EOSE after a short delay
}

wss.on('connection', (ws) => {
  log('info', 'nostr_ws_connection');
  ws.subs = new Map(); // id -> {filters}
  ws.on('message', (data) => {
    let msg;
    try { msg = JSON.parse(data.toString()); } catch { return; }
    if (!Array.isArray(msg) || msg.length === 0) return;
    const [type, ...rest] = msg;
    if (type === 'REQ') {
      const [subId, ...filters] = rest;
      ws.subs.set(subId, { filters });
      // initial catch-up
      for (const f of filters) {
        fetchStored(f, (evt) => send(ws, ['EVENT', subId, evt]), () => send(ws, ['EOSE', subId]));
      }
    } else if (type === 'CLOSE') {
      const [subId] = rest;
      ws.subs.delete(subId);
    } else if (type === 'EVENT') {
      const [evt] = rest;
      // Inline minimal publish path: reuse policies as in HTTP
      if (!evt || typeof evt !== 'object') return send(ws, ['OK', evt?.id || null, false, 'invalid: bad format']);
      // Future timestamp check
      if (REJECT_FUTURE_SECONDS > 0) {
        const now = Math.floor(Date.now() / 1000);
        if (evt.created_at > now + REJECT_FUTURE_SECONDS) return send(ws, ['OK', evt.id || null, false, 'blocked: created_at_in_future']);
      }
      // Author policy
      if (AUTHOR_BLACKLIST.includes(evt.pubkey)) return send(ws, ['OK', evt.id || null, false, 'blocked: author_denied']);
      if (AUTHOR_WHITELIST.length && !AUTHOR_WHITELIST.includes(evt.pubkey)) return send(ws, ['OK', evt.id || null, false, 'blocked: author_not_whitelisted']);
      // Pay gate
      if (PAY.enabled && PAY.admission_cost > 0 && !paidAuthors.has(evt.pubkey)) return send(ws, ['OK', evt.id || null, false, 'blocked: payment_required']);
      // Store event (intern if enabled)
      if (INTERN.enabled) {
        const comp = compactEvent(evt) || evt;
        const rec = { blob$: JSON.stringify(comp) };
        if (INTERN.keepRaw) rec.raw = JSON.stringify(evt);
        ns.get('events').get(evt.id).put(rec);
      } else {
        ns.get('events').get(evt.id).put({ blob: JSON.stringify(evt) });
      }
      ns.get('by_pubkey').get(evt.pubkey).get(evt.created_at).put({ ref: evt.id });
      ns.get('by_kind').get(String(evt.kind)).get(evt.created_at).put({ ref: evt.id });
      indexEventExtras(evt);
      indexRelayListEvent(evt);
      send(ws, ['OK', evt.id || null, true, '']);
      // Fanout to live subs matching authors/kinds
      for (const [subId, state] of ws.subs.entries()) {
        const filters = state.filters || [];
        for (const f of filters) {
          const authors = f.authors ? new Set(f.authors) : null;
          const kinds = f.kinds ? new Set(f.kinds) : null;
          if (authors && !authors.has(evt.pubkey)) continue;
          if (kinds && !kinds.has(evt.kind)) continue;
          send(ws, ['EVENT', subId, evt]);
        }
      }
    }
  });
});

// ------------------------
// M1: Auth (NIP-42-like placeholder), Events API, Replaceables, Deletions, Expirations
// ------------------------

const AUTH = {
  challenges: new Map(), // pubkey -> {challenge, exp}
  sessions: new Map()    // pubkey -> {exp}
};

function ttl(ms) { return Date.now() + ms; }
function randomChallenge() { return Math.random().toString(36).slice(2) + Date.now().toString(36); }

// Issue challenge
app.get('/auth/challenge', (req, res) => {
  const pubkey = (req.query.pubkey || '').toString();
  if (!pubkey) return res.status(400).json({ error: 'pubkey required' });
  const chal = randomChallenge();
  AUTH.challenges.set(pubkey, { challenge: chal, exp: ttl(5 * 60 * 1000) });
  res.json({ pubkey, challenge: chal, expires_in: 300 });
});

// Verify challenge (placeholder): accept if provided sig equals challenge (kept for backward-compat)
app.post('/auth/verify', (req, res) => {
  const { pubkey, challenge, sig } = req.body || {};
  if (!pubkey || !challenge || !sig) return res.status(400).json({ error: 'pubkey, challenge, sig required' });
  const rec = AUTH.challenges.get(pubkey);
  if (!rec || rec.challenge !== challenge || rec.exp < Date.now()) return res.status(400).json({ error: 'invalid challenge' });
  if (sig !== challenge) return res.status(400).json({ error: 'invalid signature (M1 placeholder)' });
  AUTH.sessions.set(pubkey, { exp: ttl(60 * 60 * 1000) }); // 1h session
  res.json({ ok: true, pubkey, expires_in: 3600 });
});

// Verify via NIP-42-like signed event
// Expect body: { event: {...} }
// Event must be kind 22242, signed by pubkey, include tag ["challenge", <value>], and optional ["relay", <url>]
app.post('/auth/verify_nip42', async (req, res) => {
  try {
    const { event } = req.body || {};
    if (!event || typeof event !== 'object') return res.status(400).json({ error: 'event required' });
    if (typeof event.kind !== 'number' || !event.pubkey || !Array.isArray(event.tags)) {
      return res.status(400).json({ error: 'invalid event' });
    }
    if (event.kind !== 22242) return res.status(400).json({ error: 'wrong kind' });
    // Verify ID and signature
    const id = getEventHash(event);
    if (id !== event.id) return res.status(400).json({ error: 'bad id' });
    if (!verifyEvent(event)) return res.status(400).json({ error: 'bad signature' });

    // Validate challenge
    const chalTag = event.tags.find(t => Array.isArray(t) && t[0] === 'challenge' && t[1]);
    const chal = chalTag && chalTag[1];
    if (!chal) return res.status(400).json({ error: 'missing challenge tag' });
    const rec = AUTH.challenges.get(event.pubkey);
    if (!rec || rec.challenge !== chal || rec.exp < Date.now()) return res.status(400).json({ error: 'invalid challenge' });

    // Optional: check relay tag matches this server
    const relayTag = event.tags.find(t => Array.isArray(t) && t[0] === 'relay' && t[1]);
    if (relayTag && typeof relayTag[1] === 'string') {
      // Best-effort check; don't hard fail if mismatch for now
    }

    AUTH.sessions.set(event.pubkey, { exp: ttl(60 * 60 * 1000) });
    res.json({ ok: true, pubkey: event.pubkey, expires_in: 3600 });
  } catch (e) {
    log('error', 'auth_verify_nip42_error', { err: String(e) });
    res.status(500).json({ error: 'internal_error' });
  }
});

app.post('/pay/invoice', requireAuth, async (req, res) => {
  try {
    if (!PAY.enabled) return res.status(400).json({ error: 'pay_disabled' });
    const amount = Number(req.body?.amount || PAY.admission_cost || 0);
    if (!amount || amount <= 0) return res.status(400).json({ error: 'invalid_amount' });
    const proc = (PAY.processor || '').toLowerCase();
    if (proc === 'lnbits') {
      if (!LNBITS.url || !LNBITS.apiKey) return res.status(400).json({ error: 'lnbits_not_configured' });
      const resp = await fetch(`${LNBITS.url.replace(/\/$/, '')}/api/v1/payments`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'X-Api-Key': LNBITS.apiKey },
        body: JSON.stringify({ out: false, amount, memo: `admission:${req.pubkey}` })
      });
      if (!resp.ok) return res.status(502).json({ error: 'lnbits_error' });
      const data = await resp.json();
      if (!data || !data.payment_request || !data.payment_hash) return res.status(502).json({ error: 'lnbits_bad_response' });
      pendingInvoices.set(data.payment_hash, req.pubkey);
      return res.json({ ok: true, payment_request: data.payment_request, payment_hash: data.payment_hash });
    } else if (proc === 'clnrest') {
      if (!CLN.url || !CLN.rune) return res.status(400).json({ error: 'cln_not_configured' });
      const label = `admission-${req.pubkey}-${Date.now()}`;
      // amount is in sats; CLN REST commonly uses amount_msat
      const body = { amount_msat: `${amount}000msat`, label, description: `admission:${req.pubkey}` };
      const resp = await fetch(`${CLN.url.replace(/\/$/, '')}${CLN.invoicePath}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'Rune': CLN.rune },
        body: JSON.stringify(body)
      });
      if (!resp.ok) return res.status(502).json({ error: 'cln_error' });
      const data = await resp.json();
      // Attempt to read common fields
      const pr = data.bolt11 || data.payment_request || data.result?.bolt11;
      const hash = data.payment_hash || data.payment_hash || data.result?.payment_hash;
      if (!pr) return res.status(502).json({ error: 'cln_bad_response' });
      pendingLabels.set(label, req.pubkey);
      if (hash) pendingInvoices.set(hash, req.pubkey);
      return res.json({ ok: true, payment_request: pr, payment_hash: hash, label });
    }
    return res.status(400).json({ error: 'unsupported_processor' });
  } catch (e) {
    log('error', 'pay_invoice_error', { err: String(e) });
    res.status(500).json({ error: 'internal_error' });
  }
});

function requireAuth(req, res, next) {
  const pubkey = (req.headers['x-pubkey'] || req.body?.pubkey || '').toString();
  if (!pubkey) return res.status(401).json({ error: 'x-pubkey required' });
  const sess = AUTH.sessions.get(pubkey);
  if (!sess || sess.exp < Date.now()) return res.status(401).json({ error: 'not authenticated' });
  req.pubkey = pubkey;
  next();
}

// Namespaces (use existing ns declared earlier)

// Helpers for replaceables
const REPLACEABLE_KINDS = new Set([0, 3, 41]);
const PARAM_REPLACEABLE_RANGE = [30000, 40000]; // inclusive start, exclusive end
function isParamReplaceable(kind) { return kind >= PARAM_REPLACEABLE_RANGE[0] && kind < PARAM_REPLACEABLE_RANGE[1]; }

// POST /events: publish an event with basic semantics
app.post('/events', requireAuth, async (req, res) => {
  try {
    const evt = req.body;
    if (!evt || typeof evt !== 'object') return res.status(400).json({ error: 'invalid event' });
    if (!evt.id || !evt.pubkey || typeof evt.kind !== 'number' || !evt.created_at) {
      return res.status(400).json({ error: 'missing fields: id, pubkey, kind, created_at' });
    }
    // Enforce authenticated pubkey matches event author
    if (req.pubkey !== evt.pubkey) return res.status(401).json({ error: 'pubkey mismatch' });

    // Author allow/deny
    if (AUTHOR_BLACKLIST.includes(evt.pubkey)) { METRICS.rejected_author_deny++; return res.status(403).json({ error: 'author_denied' }); }
    if (AUTHOR_WHITELIST.length && !AUTHOR_WHITELIST.includes(evt.pubkey)) { METRICS.rejected_author_not_whitelisted++; return res.status(403).json({ error: 'author_not_whitelisted' }); }

    // Reject excessive future timestamps
    if (REJECT_FUTURE_SECONDS > 0) {
      const now = Math.floor(Date.now() / 1000);
      if (evt.created_at > now + REJECT_FUTURE_SECONDS) { METRICS.rejected_future++; return res.status(400).json({ error: 'created_at_in_future' }); }
    }

    // Per-pubkey simple rate limit (per second window)
    if (PER_PUBKEY_RPS > 0) {
      const bucket = Math.floor(Date.now() / 1000);
      const info = perKeyRate.get(evt.pubkey) || { ts: bucket, count: 0 };
      if (info.ts !== bucket) { info.ts = bucket; info.count = 0; }
      if (info.count >= PER_PUBKEY_RPS) { METRICS.per_pubkey_limited++; return res.status(429).json({ error: 'rate_limited' }); }
      info.count++;
      perKeyRate.set(evt.pubkey, info);
    }

    // NIP-05 admission control
    if (NIP05.mode === 'enforced') {
      if (!isNip05Verified(evt.pubkey)) {
        return res.status(403).json({ error: 'nip05_required' });
      }
    } else if (NIP05.mode === 'passive') {
      // Opportunistically verify on kind 0 if nip05 is present
      if (evt.kind === 0) {
        try {
          const meta = JSON.parse(evt.content || '{}');
          const ident = parseNip05Identifier(meta.nip05);
          if (ident) await verifyNip05(evt.pubkey, ident);
        } catch {}
      }
    }

    // Store event as JSON blob or compacted blob$
    if (INTERN.enabled) {
      const comp = compactEvent(evt) || evt;
      const rec = { blob$: JSON.stringify(comp) };
      if (INTERN.keepRaw) rec.raw = JSON.stringify(evt);
      ns.get('events').get(evt.id).put(rec);
    } else {
      ns.get('events').get(evt.id).put({ blob: JSON.stringify(evt) });
    }

    // Indexes (minimal for M1)
    ns.get('by_pubkey').get(evt.pubkey).get(evt.created_at).put({ ref: evt.id });
    ns.get('by_kind').get(String(evt.kind)).get(evt.created_at).put({ ref: evt.id });
    indexEventExtras(evt);

    // Replaceable handling
    if (REPLACEABLE_KINDS.has(evt.kind)) {
      ns.get('replaceable').get(evt.pubkey).get(String(evt.kind)).put(evt.id);
    }
    if (isParamReplaceable(evt.kind)) {
      const dtag = Array.isArray(evt.tags) ? evt.tags.find(t => Array.isArray(t) && t[0] === 'd' && t[1]) : null;
      const d = dtag ? dtag[1] : undefined;
      if (d) {
        ns.get('p_replaceable').get(evt.pubkey).get(String(evt.kind)).get(d).put(evt.id);
      }
    }

    // Expiration (NIP-40): tag ["expiration", ts]
    const expTag = Array.isArray(evt.tags) ? evt.tags.find(t => Array.isArray(t) && t[0] === 'expiration' && t[1]) : null;
    if (expTag) {
      const ts = Number(expTag[1]);
      if (Number.isFinite(ts)) ns.get('expires').get(String(ts)).get(evt.id).put(true);
    }

    // DM gating and indexing (kinds 4/44/1059)
    const DM_KINDS = new Set([4, 44, 1059]);
    if (DM_KINDS.has(evt.kind)) {
      const ptag = Array.isArray(evt.tags) ? evt.tags.find(t => Array.isArray(t) && t[0] === 'p' && t[1]) : null;
      const recipient = ptag ? ptag[1] : null;
      if (!recipient) return res.status(400).json({ error: 'dm_missing_recipient' });
      // Index into recipient's inbox; reading will require recipient auth via HTTP API
      ns.get('dm_inbox').get(recipient).get(evt.created_at).put({ ref: evt.id, from: evt.pubkey });
    }

    log('info', 'event_published', { id: evt.id, kind: evt.kind, pubkey: evt.pubkey, reqId: req.reqId });
    res.json({ ok: true, id: evt.id });
  } catch (e) {
    log('error', 'event_publish_error', { err: String(e), reqId: req.reqId });
    res.status(500).json({ error: 'internal_error' });
  }
});

// Minimal DM read API (requires recipient auth)
app.get('/dms', requireAuth, async (req, res) => {
  try {
    const since = Number(req.query.since || 0);
    const limit = Number(req.query.limit || 50);
    const inbox = [];
    const box = ns.get('dm_inbox').get(req.pubkey);
    // Collect up to limit entries (best-effort)
    await new Promise(resolve => {
      let count = 0;
      box.map().once((idx, ts) => {
        const t = Number(ts);
        if (!Number.isFinite(t) || t < since) return;
        if (idx && idx.ref) {
          inbox.push({ ts: t, id: idx.ref, from: idx.from });
          count++;
          if (count >= limit) resolve();
        }
      });
      // Timeout to avoid hanging
      setTimeout(resolve, 200);
    });
    res.json({ ok: true, items: inbox.sort((a,b) => b.ts - a.ts).slice(0, limit) });
  } catch (e) {
    log('error', 'dm_list_error', { err: String(e) });
    res.status(500).json({ error: 'internal_error' });
  }
});

// POST /events/delete: deletion events (kind 5-like)
app.post('/events/delete', requireAuth, (req, res) => {
  const { pubkey, ids } = req.body || {};
  if (!pubkey || !Array.isArray(ids) || !ids.length) return res.status(400).json({ error: 'pubkey and ids required' });
  ids.forEach(id => {
    ns.get('tombstone').get(id).put({ by: pubkey, at: Date.now() });
    // Optional immediate nulling of event blob
    ns.get('events').get(id).put(null);
  });
  log('info', 'events_deleted', { count: ids.length });
  res.json({ ok: true, deleted: ids.length });
});

// General expiration janitor (for expires namespace)
function runGeneralExpiration() {
  try {
    const now = Math.floor(Date.now() / 1000);
    ns.get('expires').map().once((_, tsStr) => {
      const ts = Number(tsStr);
      if (!Number.isFinite(ts) || ts > now) return;
      ns.get('expires').get(tsStr).map().once((flag, eventId) => {
        if (!flag) return;
        ns.get('events').get(eventId).put(null);
        ns.get('expires').get(tsStr).get(eventId).put(null);
      });
    });
  } catch {}
}
setInterval(runGeneralExpiration, 60 * 1000);

// Search API
app.get('/search', async (req, res) => {
  try {
    const authors = (req.query.authors ? String(req.query.authors).split(',').map(s=>s.trim()).filter(Boolean) : []);
    const kinds = (req.query.kinds ? String(req.query.kinds).split(',').map(s=>Number(s)).filter(n=>Number.isFinite(n)) : []);
    const since = Number(req.query.since || 0);
    const limit = Math.max(1, Math.min(500, Number(req.query.limit || 100)));
    const q = String(req.query.q || '').trim();
    const hashtags = (req.query.t ? String(req.query.t).split(',').map(normHashtag).filter(Boolean) : []);
    const pref = (req.query.p ? String(req.query.p).split(',').map(s=>s.trim()).filter(Boolean) : []);
    const eref = (req.query.e ? String(req.query.e).split(',').map(s=>s.trim()).filter(Boolean) : []);

    const candidate = new Map(); // id -> ts
    function addCandidate(id, ts) {
      if (!id) return;
      const prev = candidate.get(id) || 0;
      if (ts > prev) candidate.set(id, ts);
    }

    const tasks = [];
    function collectMap(node, handler) {
      try { node.map().once(handler); } catch {}
    }

    if (authors.length) {
      for (const pk of authors) {
        tasks.push(() => new Promise(resolve => {
          ns.get('by_pubkey').get(pk).map().once((idx, ts) => {
            if (idx && idx.ref) addCandidate(idx.ref, Number(ts)||0);
          });
          setTimeout(resolve, 200);
        }));
      }
    }
    if (kinds.length) {
      for (const k of kinds) {
        tasks.push(() => new Promise(resolve => {
          ns.get('by_kind').get(String(k)).map().once((idx, ts) => {
            if (idx && idx.ref) addCandidate(idx.ref, Number(ts)||0);
          });
          setTimeout(resolve, 200);
        }));
      }
    }
    if (hashtags.length) {
      for (const t of hashtags) {
        tasks.push(() => new Promise(resolve => {
          ns.get('by_tag').get('t').get(t).map().once((idx, ts) => {
            if (idx && idx.ref) addCandidate(idx.ref, Number(ts)||0);
          });
          setTimeout(resolve, 200);
        }));
      }
    }
    if (pref.length) {
      for (const p of pref) {
        tasks.push(() => new Promise(resolve => {
          ns.get('by_tag').get('p').get(p).map().once((idx, ts) => {
            if (idx && idx.ref) addCandidate(idx.ref, Number(ts)||0);
          });
          setTimeout(resolve, 200);
        }));
      }
    }
    if (eref.length) {
      for (const e of eref) {
        tasks.push(() => new Promise(resolve => {
          ns.get('by_tag').get('e').get(e).map().once((idx, ts) => {
            if (idx && idx.ref) addCandidate(idx.ref, Number(ts)||0);
          });
          setTimeout(resolve, 200);
        }));
      }
    }
    if (q) {
      const toks = tokenizeContent(q);
      for (const tok of toks) {
        tasks.push(() => new Promise(resolve => {
          ns.get('idx').get('token').get(tok).map().once((idx, ts) => {
            if (idx && idx.ref) addCandidate(idx.ref, Number(ts)||0);
          });
          setTimeout(resolve, 200);
        }));
      }
    }

    for (const t of tasks) { await t(); }

    const ids = Array.from(candidate.entries())
      .filter(([, ts]) => (Number(ts)||0) >= since)
      .sort((a,b) => b[1]-a[1])
      .slice(0, limit)
      .map(([id]) => id);

    const events = [];
    await Promise.all(ids.map(id => new Promise(resolve => {
      ns.get('events').get(id).once((node) => {
        nodeToEvent(node, (e) => { if (e) events.push(e); resolve(); });
      });
      setTimeout(resolve, 200);
    })));

    // Optional precise filtering post-load
    const aSet = authors.length ? new Set(authors) : null;
    const kSet = kinds.length ? new Set(kinds) : null;
    const filtered = events.filter(e => (
      (!aSet || aSet.has(e.pubkey)) && (!kSet || kSet.has(e.kind)) && (e.created_at >= since)
    ));

    filtered.sort((a,b) => b.created_at - a.created_at);
    res.json({ ok: true, count: filtered.length, events: filtered.slice(0, limit) });
  } catch (e) {
    log('error', 'search_error', { err: String(e) });
    res.status(500).json({ error: 'internal_error' });
  }
});
