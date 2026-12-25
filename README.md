# Base Intel x402 API Microservice

Self-contained, zero-API-key FastAPI microservice gated by the **x402 v2** HTTP `402 Payment Required` protocol (with legacy v1 `X-PAYMENT` compatibility).

Payments settle directly in canonical **USDC on Base mainnet** (`eip155:8453`) to `0x460eFd101639f1D69E7B82432F3Aa2D177632f2c` via an x402 facilitator — **no private key and no gas required on this server**.

## Endpoints & Pricing

| Method | Path | Price | Purpose |
| --- | --- | --- | --- |
| `GET` | `/health` | Free | Health check and payment configuration |
| `GET` | `/` | Free | JSON service catalog and curl quickstart |
| `GET` | `/.well-known/x402.json` | Free | x402 discovery manifest (`/.well-known/x402` alias included) |
| `GET` | `/llms.txt` | Free | Plain-text guide for AI agents & LLMs |
| `GET` | `/openapi.json` | Free | OpenAPI 3.1 schema with `x-payment-info` & `x-bazaar` metadata |
| `GET` | `/v1/gas` | **$0.002 USDC** (`2000`) | Live Base, Ethereum & Arbitrum gas + USD tx cost estimates (Chainlink oracle) |
| `GET` | `/v1/token-check?address=0x...&chain=base` | **$0.005 USDC** (`5000`) | Live ERC-20 metadata, EIP-1967/1167 proxy check, Sourcify status & bytecode risk heuristics |
| `GET` | `/v1/wallet-snapshot?address=0x...` | **$0.003 USDC** (`3000`) | Live ETH, USDC, nonce & USD totals across Ethereum, Base & Arbitrum |
| `GET` | `/v1/bounty-score?url=https://...` | **$0.005 USDC** (`5000`) | SSRF-safe deterministic bounty risk/ROI scorer (GitHub issues & public listings) |

- **Network:** `eip155:8453` (Base mainnet)
- **Asset:** `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` (USDC, 6 decimals, EIP-712 domain `"USD Coin"` v`"2"`)
- **Pay To:** `0x460eFd101639f1D69E7B82432F3Aa2D177632f2c`
- **Scheme:** `exact`
- **Default Facilitator:** `https://facilitator.payai.network` (override via `X402_FACILITATOR_URL`)

## Security Model

- **Fail-closed payments:** Every `/v1/*` request returns `402 Payment Required` unless a valid signed payment passes local structure checks, remote facilitator `POST /verify` (`isValid: true`), and remote facilitator `POST /settle` (`success: true` when `X402_REQUIRE_SETTLE=true`).
- **Pay only on success:** Invalid query parameters (`400`) and upstream RPC errors (`502`) are never settled.
- **SSRF protection:** `/v1/bounty-score` resolves DNS, blocks private/loopback/link-local/metadata IPs (including across redirects), enforces `http`/`https`, and caps response bodies at 512 KB.

## Local Run & Tests

```bash
# Run locally from /home/antigravity
uvicorn x402_service.app:app --host 0.0.0.0 --port 8080

# Offline unit tests (no httpx/pytest required)
python3 -m unittest discover -s /home/antigravity/x402_service -v

# Include live public RPC smoke tests
RUN_LIVE_TESTS=1 python3 -m unittest discover -s /home/antigravity/x402_service -v
```

Verify the 402 challenge locally:

```bash
curl -i http://127.0.0.1:8080/v1/gas
curl -sD - -o /dev/null http://127.0.0.1:8080/v1/gas \
  | grep -i '^payment-required:' | cut -d' ' -f2- | tr -d '\r' | base64 -d | jq .
```

## Deploy

### 1. Google Cloud Run

```bash
cd /home/antigravity/x402_service
gcloud run deploy base-intel-x402 \
  --source . \
  --region us-central1 \
  --allow-unauthenticated \
  --port 8080 \
  --memory 256Mi \
  --cpu 1 \
  --set-env-vars "X402_PAY_TO=0x460eFd101639f1D69E7B82432F3Aa2D177632f2c,X402_NETWORK=eip155:8453,X402_ASSET=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913,X402_FACILITATOR_URL=https://facilitator.payai.network,X402_REQUIRE_SETTLE=true"
```

### 2. Fly.io

A ready-to-use `fly.toml` is included:

```bash
cd /home/antigravity/x402_service
fly apps create base-intel-x402
fly deploy
```

### 3. Railway

```bash
cd /home/antigravity/x402_service
railway init
railway variables set \
  X402_PAY_TO=0x460eFd101639f1D69E7B82432F3Aa2D177632f2c \
  X402_NETWORK=eip155:8453 \
  X402_ASSET=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913 \
  X402_FACILITATOR_URL=https://facilitator.payai.network \
  X402_REQUIRE_SETTLE=true
railway up
```

### 4. Production Facilitator (Optional: Coinbase CDP)

For mainnet SLA and automatic Bazaar indexing, point at Coinbase CDP's facilitator:

```bash
X402_FACILITATOR_URL=https://api.cdp.coinbase.com/platform/v2/x402
X402_FACILITATOR_AUTH_TOKEN=<your_cdp_bearer_jwt>
X402_PUBLIC_BASE_URL=https://<your-deployed-domain>
```

### 5. Register on x402scan & Verify Discovery

Once deployed over HTTPS:

1. Submit `https://<your-deployed-domain>` at `https://www.x402scan.com/resources/register` (it reads `/openapi.json`, `/.well-known/x402.json`, and probes runtime `402` responses).
2. Confirm every endpoint responds cleanly:
   - `curl -s https://<your-deployed-domain>/health | jq .`
   - `curl -s https://<your-deployed-domain>/.well-known/x402.json | jq .`
   - `curl -i https://<your-deployed-domain>/v1/gas` (expect HTTP `402` + `PAYMENT-REQUIRED` header).
3. Monitor incoming USDC directly on BaseScan:
   `https://basescan.org/token/0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913?a=0x460eFd101639f1D69E7B82432F3Aa2D177632f2c`

## Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `X402_PAY_TO` | `0x460eFd101639f1D69E7B82432F3Aa2D177632f2c` | Recipient wallet address on Base |
| `X402_NETWORK` | `eip155:8453` | CAIP-2 network identifier |
| `X402_ASSET` | `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` | ERC-20 token contract (canonical Base USDC) |
| `X402_FACILITATOR_URL` | `https://facilitator.payai.network` | Facilitator base URL (`/verify`, `/settle`) |
| `X402_FACILITATOR_AUTH_TOKEN` | *(unset)* | Optional Bearer token (required for CDP facilitator) |
| `X402_REQUIRE_SETTLE` | `true` | Fail closed with 402 if `/settle` does not succeed |
| `X402_PUBLIC_BASE_URL` | *(auto from request)* | Override advertised origin in discovery/402 docs |
| `PORT` | `8080` | Server listen port |
