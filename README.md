# GUN Relay (Nostr-compatible scaffold)

Minimal GUN-based relay scaffold with a Nostr WebSocket shim, NIP-11-style info, optional admission controls, and a small browser demo client. Built for local development and experimentation, not production hardening.

## Features

- **GUN relay at `/gun`**
- **Nostr WS shim** on a dedicated port (default `7400`) handling `REQ`, `EVENT`, `CLOSE`
- **NIP-11-like info** at `/.well-known/relay.json`
- **Health/Readiness** endpoints: `/healthz`, `/ready`
- **Metrics** endpoint: `/metrics` (Prometheus-style counters)
- **CORS** with allowlist via `ALLOW_ORIGINS`
- **Basic limits**: global msg/sec, per-pubkey RPS, max event/WS sizes
- **Optional NIP-05 verification**: disabled/passive/enforced modes
- **Pay-to-relay scaffolding**: LNBits or CLN REST (disabled by default)
- **Replaceables/Parameterized Replaceables** indexing
- **Deletions and expirations** support
- **DM inbox** minimal HTTP read API
- **Content indexes**: by author, kind, tags (`p/e/t`), tokenized text search
- **Relay directory** from kind `10002` events with health checks and simple ranking
- **String interning** (compact storage with SID dictionary) toggleable via env
- **Static demo client** served from `/` (public/index.html)

## Requirements

- Node.js 18+
- npm 8+

## Quick start

1. Install deps
   ```bash
   npm install
   ```
2. Configure (optional). Review `.env` and adjust as needed.
3. Start the relay
   ```bash
   npm start
   ```
4. Open the demo client
   - http://localhost:7000
   - It connects to `ws://localhost:7000/gun`
5. Nostr WebSocket shim
   - Connect to `ws://localhost:7400`

### Useful checks

- Relay info: `curl http://localhost:7000/.well-known/relay.json`
- Health: `curl http://localhost:7000/healthz`
- Ready: `curl -i http://localhost:7000/ready`
- Metrics: `curl http://localhost:7000/metrics`
- Peers: `curl http://localhost:7000/peers`

## Scripts

- `npm start` — start server
- `npm run dev` — start with `NODE_ENV=development`

## Configuration (env)

- **HOST**: bind address (default `0.0.0.0`)
- **PORT**: HTTP port for Express/GUN (default `7000`)
- **NOSTR_WS_PORT**: WS shim port (default `7400`)
- **ALLOW_ORIGINS**: CORS allowlist (comma-separated, `*` allowed)
- **RELAY_NAME/RELAY_DESC/RELAY_URL**: info document fields
- **MESSAGES_PER_SEC**: global inbound msg/sec cap (default `50`)
- **PER_PUBKEY_RPS**: per-pubkey publish limit/sec (default `10`)
- **MAX_EVENT_BYTES**: max size for event payload (`131072`)
- **MAX_WS_MESSAGE_BYTES**: max size for inbound WS message (`131072`)
- **REJECT_FUTURE_SECONDS**: reject events far in the future (default `1800`)
- **NIP05_MODE**: `disabled|passive|enforced`
- **NIP05_DOMAIN_WHITELIST / NIP05_DOMAIN_BLACKLIST**: domain filters
- **NIP05_VERIFY_TTL_SECONDS**: cache TTL for verifications (default 7d)
- **PAY_ENABLED**: enable pay-to-relay scaffold (`false` by default)
- **PAY_PROCESSOR**: `none|lnbits|clnrest`
- **PAY_ADMISSION_COST / PAY_COST_PER_EVENT**: sats pricing
- **LNBITS_URL / LNBITS_API_KEY**: LNBits config
- **CLN_URL / CLN_RUNE**: Core Lightning REST config
- **GUN_PEERS**: comma-separated peer URLs to connect to
- **INTERN_ENABLED / INTERN_KEEP_RAW / INTERN_LRU_SIZE**: string interning controls

Note: `.env` includes `RADATA_DIR` and `SNAPSHOT_DIR` placeholders not actively used by the current server code.

## HTTP API

- **GET `/.well-known/relay.json`**
  - Returns: relay info document with supported NIPs and limits

- **GET `/healthz`** → `ok`
- **GET `/ready`** → `ready` when listener is up
- **GET `/metrics`** → Prometheus counters
- **GET `/peers`** → configured GUN peers

- **GET `/relaydir`**
  - Query: `pubkey`, `limit` (1-100), `require_nips` (comma-separated)
  - Returns ranked relay entries from observed kind-10002 tags with basic health info

### Auth (M1 placeholder + NIP-42 verification)

- **GET `/auth/challenge?pubkey=...`** → `{pubkey, challenge, expires_in}`
- **POST `/auth/verify`** → `{ok: true}`
  - Body: `{ pubkey, challenge, sig }`
  - M1 placeholder accepts `sig === challenge` for dev only
- **POST `/auth/verify_nip42`**
  - Body: `{ event }` where event is kind `22242`, properly signed, with tag `["challenge", value]`

### Events

- **POST `/events`** (requires auth)
  - Header: `x-pubkey: <pubkey>`
  - Body: Nostr event JSON `{id, pubkey, kind, created_at, content, tags}`
  - Enforces: author allow/deny, future timestamp guard, per-pubkey RPS, optional NIP-05 admission, optional pay gate
  - Storage: JSON blob or compacted `blob$` if string interning is enabled
  - Indexes: by pubkey, by kind, by tags (`p/e/t`), token index, replaceables, expirations

- **POST `/events/delete`** (requires auth)
  - Body: `{ pubkey, ids: [eventId, ...] }`
  - Tombstones and removes the event blobs

### DMs

- **GET `/dms`** (requires auth)
  - Query: `since`, `limit`
  - Reads minimal inbox indexed by recipient pubkey for kinds 4/44/1059

### Search

- **GET `/search`**
  - Query params
    - `authors` comma-separated pubkeys
    - `kinds` comma-separated integers
    - `since` unix seconds
    - `limit` max results
    - `q` free-text (tokenized)
    - `t` hashtags (`,` list)
    - `p` `p` tag values
    - `e` `e` tag values
  - Returns events sorted by recency after light post-filtering

#### HTTP search command examples

```bash
# 1) Latest public events (default limit=100)
curl -s "http://localhost:7000/search"

# 2) Free text search (tokenized)
curl -s "http://localhost:7000/search?q=hello%20world"

# 3) Filter by authors (comma-separated pubkeys)
curl -s "http://localhost:7000/search?authors=PUBKEY1,PUBKEY2"

# 4) Filter by kinds (e.g., 1=note, 0=profile)
curl -s "http://localhost:7000/search?kinds=1,0"

# 5) Since a timestamp (unix seconds)
curl -s "http://localhost:7000/search?since=1700000000"

# 6) Limit results (1..500)
curl -s "http://localhost:7000/search?limit=50"

# 7) Hashtag search (NIP-12 style 't' tag); supports multiple, comma-separated
curl -s "http://localhost:7000/search?t=nostr,gun"

# 8) Tag filters: 'p' (people/pubkeys) and 'e' (event references)
curl -s "http://localhost:7000/search?p=PUBKEY1"
curl -s "http://localhost:7000/search?e=EVENTID1,EVENTID2"

# 9) Combined filters
curl -s "http://localhost:7000/search?kinds=1&since=1700000000&limit=100&q=relay&t=nostr"
```

## Nostr WebSocket shim

- Listens on `ws://HOST:NOSTR_WS_PORT`
- Supports: `REQ`, `EVENT`, `CLOSE`, `EOSE`, `OK`
- Filter support: authors, kinds, since, limit (basic)
- Events published via WS follow the same checks as HTTP publish path

## Static demo client

- Served from `/` and connects to same-origin `/gun`
- Simple form to write feed entries under `nostr:v1/feed`
- Live updates via GUN subscriptions

## Deployment notes

- Terminate TLS at a reverse proxy (Caddy/Nginx) and forward to this app
- Expose `/gun` over WSS; maintain Nostr WS shim port or proxy it to a standard path
- Set `RELAY_URL`, adjust `ALLOW_ORIGINS`, and configure `GUN_PEERS` for federation

## Development

- Logs are JSON-structured in many paths via an internal logger
- Use `npm run dev` to set `NODE_ENV=development`

## Troubleshooting

- If the browser client can’t connect, verify the console and that `/gun` is reachable over WS
- For Nostr clients, ensure you are connecting to the shim port (`7400` by default)
- Check `/metrics` for drops due to size or rate limits
- If enabling pay-to-relay, ensure LNBits or CLN REST credentials are valid# GunDB-Relay
