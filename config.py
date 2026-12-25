"""Configuration constants and runtime settings for the x402 revenue microservice."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any

# Canonical payout & payment network defaults (Base mainnet + canonical Circle USDC)
DEFAULT_PAY_TO = "0x460eFd101639f1D69E7B82432F3Aa2D177632f2c"
BASE_NETWORK_CAIP2 = "eip155:8453"
BASE_USDC_ADDRESS = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
BASE_USDC_EIP712_DOMAIN = {"name": "USD Coin", "version": "2"}
USDC_DECIMALS = 6

# Verified permissionless Base mainnet (eip155:8453) x402 facilitator (no API key required)
DEFAULT_FACILITATOR_URL = "https://facilitator.payai.network"

# Chainlink ETH/USD AggregatorV3Interface on Base mainnet (zero-API-key oracle)
BASE_CHAINLINK_ETH_USD = "0x71041dddad3595F9CEd3DcCFBe3D1F4b0a16Bb70"


@dataclass(frozen=True)
class ChainConfig:
    key: str
    name: str
    chain_id: int
    caip2: str
    usdc_address: str
    rpcs: tuple[str, ...]
    explorer_tx_prefix: str
    explorer_addr_prefix: str


CHAINS: dict[str, ChainConfig] = {
    "ethereum": ChainConfig(
        key="ethereum",
        name="Ethereum",
        chain_id=1,
        caip2="eip155:1",
        usdc_address="0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
        rpcs=(
            "https://ethereum-rpc.publicnode.com",
            "https://cloudflare-eth.com",
            "https://eth.drpc.org",
        ),
        explorer_tx_prefix="https://etherscan.io/tx/",
        explorer_addr_prefix="https://etherscan.io/address/",
    ),
    "base": ChainConfig(
        key="base",
        name="Base",
        chain_id=8453,
        caip2="eip155:8453",
        usdc_address=BASE_USDC_ADDRESS,
        rpcs=(
            "https://mainnet.base.org",
            "https://base-rpc.publicnode.com",
            "https://base.drpc.org",
        ),
        explorer_tx_prefix="https://basescan.org/tx/",
        explorer_addr_prefix="https://basescan.org/address/",
    ),
    "arbitrum": ChainConfig(
        key="arbitrum",
        name="Arbitrum One",
        chain_id=42161,
        caip2="eip155:42161",
        usdc_address="0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
        rpcs=(
            "https://arb1.arbitrum.io/rpc",
            "https://arbitrum-one-rpc.publicnode.com",
            "https://arbitrum.drpc.org",
        ),
        explorer_tx_prefix="https://arbiscan.io/tx/",
        explorer_addr_prefix="https://arbiscan.io/address/",
    ),
}


@dataclass(frozen=True)
class EndpointPricing:
    path: str
    method: str
    amount_atomic: str  # USDC base units (6 decimals)
    price_usd: str
    summary: str
    description: str
    query_params: dict[str, dict[str, Any]]
    output_example: dict[str, Any]
    body_params: dict[str, dict[str, Any]] = field(default_factory=dict)


ENDPOINT_CATALOG: dict[str, EndpointPricing] = {
    "/v1/gas": EndpointPricing(
        path="/v1/gas",
        method="GET",
        amount_atomic="2000",
        price_usd="0.002",
        summary="Live multi-chain gas & USD fee estimates",
        description=(
            "Live base fee, priority fee, gas price, and estimated USD cost for "
            "ETH transfers, ERC-20 transfers, and swaps across Base, Ethereum, and "
            "Arbitrum One via public RPCs and on-chain Chainlink ETH/USD oracle."
        ),
        query_params={},
        output_example={
            "ethUsd": 3200.5,
            "cheapestChain": "base",
            "chains": {
                "base": {
                    "baseFeeGwei": 0.004,
                    "priorityFeeGwei": 0.001,
                    "totalGasGwei": 0.005,
                    "estimatedCostUsd": {
                        "ethTransfer": 0.000336,
                        "erc20Transfer": 0.00104,
                        "uniswapSwap": 0.0024,
                    },
                }
            },
        },
    ),
    "/v1/token-check": EndpointPricing(
        path="/v1/token-check",
        method="GET",
        amount_atomic="5000",
        price_usd="0.005",
        summary="On-chain ERC-20 safety & metadata preflight",
        description=(
            "Zero-API-key on-chain contract inspection: ERC-20 metadata, proxy "
            "detection (EIP-1967 / EIP-1167), Sourcify verification check, and "
            "bytecode selector heuristics (mint, pause, blacklist, tax/fee, "
            "EIP-3009, EIP-2612) with deterministic risk score."
        ),
        query_params={
            "address": {
                "type": "string",
                "required": True,
                "description": "0x-prefixed 20-byte contract address",
                "example": BASE_USDC_ADDRESS,
            },
            "chain": {
                "type": "string",
                "required": False,
                "description": "Target chain: base (default), ethereum, or arbitrum",
                "example": "base",
            },
        },
        output_example={
            "chain": "base",
            "address": BASE_USDC_ADDRESS,
            "isContract": True,
            "metadata": {"name": "USD Coin", "symbol": "USDC", "decimals": 6},
            "riskScore": 25,
            "riskLevel": "medium",
            "verdict": "caution",
            "flags": ["upgradeable_proxy", "has_mint_selector"],
        },
    ),
    "/v1/wallet-snapshot": EndpointPricing(
        path="/v1/wallet-snapshot",
        method="GET",
        amount_atomic="3000",
        price_usd="0.003",
        summary="Cross-chain ETH, USDC & nonce wallet snapshot",
        description=(
            "Live native ETH balance, canonical USDC balance, transaction nonce, "
            "and contract flag across Ethereum, Base, and Arbitrum One, plus USD "
            "totals and x402 payment readiness."
        ),
        query_params={
            "address": {
                "type": "string",
                "required": True,
                "description": "0x-prefixed 20-byte EVM wallet address",
                "example": DEFAULT_PAY_TO,
            }
        },
        output_example={
            "address": DEFAULT_PAY_TO,
            "ethUsd": 3200.5,
            "totals": {
                "eth": 0.1,
                "usdc": 25.0,
                "usdEstimate": 345.05,
                "activeChains": ["base"],
                "x402Ready": True,
            },
        },
    ),
    "/v1/bounty-score": EndpointPricing(
        path="/v1/bounty-score",
        method="GET",
        amount_atomic="5000",
        price_usd="0.005",
        summary="Deterministic bounty risk & ROI scorer",
        description=(
            "SSRF-safe fetcher and deterministic rubric scorer for bug bounties, "
            "GitHub bounty issues, and JSON/HTML bounty listings. Scores payout "
            "clarity, scope clarity, competition risk, scam flags, and implied ROI."
        ),
        query_params={
            "url": {
                "type": "string",
                "required": True,
                "description": "Public http/https URL of the bounty listing or GitHub issue",
                "example": "https://github.com/owner/repo/issues/1",
            }
        },
        output_example={
            "url": "https://github.com/owner/repo/issues/1",
            "rewardDetectedUsd": 500.0,
            "roiScore": 72,
            "riskScore": 15,
            "recommendation": "pursue",
            "scamRiskFlags": [],
        },
    ),
    "/v1/crypto-quote": EndpointPricing(
        path="/v1/crypto-quote",
        method="GET",
        amount_atomic="2000",
        price_usd="0.002",
        summary="Live Coinbase USD spot crypto quotes",
        description=(
            "Live USD spot prices for up to 10 crypto ticker symbols (e.g. BTC,ETH,SOL) "
            "via the public Coinbase v2 spot price API."
        ),
        query_params={
            "symbols": {
                "type": "string",
                "required": False,
                "description": "Comma-separated ticker symbols, max 10 (default: BTC,ETH,SOL)",
                "example": "BTC,ETH,SOL",
            }
        },
        output_example={
            "source": "coinbase_public_spot",
            "currency": "USD",
            "count": 3,
            "quotes": [
                {"symbol": "BTC", "pair": "BTC-USD", "priceUsd": 65000.5, "priceStr": "65000.50"}
            ],
        },
    ),
    "/v1/domain-rdap": EndpointPricing(
        path="/v1/domain-rdap",
        method="GET",
        amount_atomic="3000",
        price_usd="0.003",
        summary="Domain RDAP registration, registrar & DNSSEC lookup",
        description=(
            "Public RDAP lookup via rdap.org with parsed registrar, registration/expiration "
            "dates, nameservers, EPP status codes, and DNSSEC delegation flag."
        ),
        query_params={
            "domain": {
                "type": "string",
                "required": True,
                "description": "Domain name to inspect (e.g. example.com)",
                "example": "example.com",
            }
        },
        output_example={
            "domain": "example.com",
            "registrar": {"name": "Example Registrar", "ianaId": "123"},
            "dates": {"registration": "1995-08-14T04:00:00Z", "expiration": "2027-08-13T04:00:00Z"},
            "nameservers": ["a.iana-servers.net", "b.iana-servers.net"],
            "status": ["client delete prohibited"],
            "dnssecSigned": True,
        },
    ),
    "/v1/hn-digest": EndpointPricing(
        path="/v1/hn-digest",
        method="GET",
        amount_atomic="2000",
        price_usd="0.002",
        summary="Live Hacker News top stories digest",
        description=(
            "Live top stories from the public Hacker News Firebase API with title, URL, "
            "score, author, comment count, timestamp, and item ID."
        ),
        query_params={
            "limit": {
                "type": "integer",
                "required": False,
                "description": "Number of top stories to return (1-30, default: 15)",
                "example": 15,
            }
        },
        output_example={
            "source": "hacker_news_firebase",
            "count": 15,
            "stories": [
                {
                    "id": 40000001,
                    "title": "Example Story",
                    "url": "https://example.com/post",
                    "score": 250,
                    "by": "pg",
                    "descendants": 84,
                }
            ],
        },
    ),
    "/v1/clean-html": EndpointPricing(
        path="/v1/clean-html",
        method="POST",
        amount_atomic="2000",
        price_usd="0.002",
        summary="HTML to clean Markdown & text extractor",
        description=(
            "Deterministic HTML-to-Markdown and plain text extractor. Accepts raw 'html' "
            "or a public SSRF-checked 'url'; strips script, style, nav, footer, noscript, "
            "svg, and HTML comments."
        ),
        query_params={},
        body_params={
            "html": {
                "type": "string",
                "required": False,
                "description": "Raw HTML string to clean",
                "example": "<html><body><nav>Menu</nav><main><h1>Hello</h1><p>World</p></main></body></html>",
            },
            "url": {
                "type": "string",
                "required": False,
                "description": "Public http/https URL to fetch (SSRF-protected) when html is omitted",
            },
            "maxChars": {
                "type": "integer",
                "required": False,
                "description": "Maximum returned characters (100-200000, default: 50000)",
                "example": 50000,
            },
        },
        output_example={
            "title": "Hello",
            "markdown": "# Hello\n\nWorld",
            "text": "Hello\n\nWorld",
            "wordCount": 2,
            "charCount": 14,
            "truncated": False,
        },
    ),
    "/v1/diff-json": EndpointPricing(
        path="/v1/diff-json",
        method="POST",
        amount_atomic="1000",
        price_usd="0.001",
        summary="Deterministic structural JSON Pointer diff",
        description=(
            "Computes RFC 6901 JSON Pointer structural diff between 'before' and 'after' "
            "JSON values, returning added, removed, and changed arrays plus summary counts."
        ),
        query_params={},
        body_params={
            "before": {
                "type": "object",
                "required": True,
                "description": "Baseline JSON value",
                "example": {"a": 1, "b": 2},
            },
            "after": {
                "type": "object",
                "required": True,
                "description": "Updated JSON value",
                "example": {"a": 1, "b": 3, "c": 4},
            },
        },
        output_example={
            "added": [{"path": "/c", "value": 4}],
            "removed": [],
            "changed": [{"path": "/b", "before": 2, "after": 3}],
            "summary": {"added": 1, "removed": 0, "changed": 1, "totalChanges": 2, "identical": False},
        },
    ),
    "/v1/accessibility-audit": EndpointPricing(
        path="/v1/accessibility-audit",
        method="POST",
        amount_atomic="2000",
        price_usd="0.002",
        summary="Deterministic HTML WCAG 2.2 static audit",
        description=(
            "Static WCAG 2.2 accessibility audit checking missing img alt, missing html lang, "
            "missing title, skipped heading levels, unlabeled form inputs, empty links/buttons, "
            "and duplicate IDs with a 0-100 score. Accepts raw 'html' or SSRF-checked 'url'."
        ),
        query_params={},
        body_params={
            "html": {
                "type": "string",
                "required": False,
                "description": "Raw HTML string to audit",
                "example": "<html lang=\"en\"><head><title>Demo</title></head><body><h1>Hi</h1><img src=\"a.png\"></body></html>",
            },
            "url": {
                "type": "string",
                "required": False,
                "description": "Public http/https URL to fetch (SSRF-protected) when html is omitted",
            },
        },
        output_example={
            "score": 88,
            "grade": "B",
            "passed": True,
            "summary": {"totalIssues": 1, "bySeverity": {"serious": 1}},
            "issues": [
                {"rule": "img-alt", "wcag": "1.1.1", "severity": "serious", "message": "Image is missing an alt attribute"}
            ],
        },
    ),
    "/v1/federal-spending": EndpointPricing(
        path="/v1/federal-spending",
        method="GET",
        amount_atomic="5000",
        price_usd="0.005",
        summary="Live USASpending.gov federal agency budget & awards",
        description=(
            "Live U.S. federal agency budgetary resources, obligations, outlays, and award "
            "transaction counts from the public USASpending.gov v2 API."
        ),
        query_params={
            "agency": {
                "type": "string",
                "required": False,
                "description": "Agency abbreviation (e.g. DOD, HHS, NASA) or 3-digit toptier code (default: DOD)",
                "example": "DOD",
            },
            "fiscal_year": {
                "type": "integer",
                "required": False,
                "description": "Federal fiscal year (2017-2030, default: 2026)",
                "example": 2026,
            },
        },
        output_example={
            "source": "usaspending_gov",
            "abbreviation": "DOD",
            "toptierCode": "097",
            "agencyName": "Department of Defense",
            "fiscalYear": 2026,
            "awards": {"obligations": 532543716720.13, "transactionCount": 4322513},
        },
    ),
    "/v1/sec-company-brief": EndpointPricing(
        path="/v1/sec-company-brief",
        method="GET",
        amount_atomic="5000",
        price_usd="0.005",
        summary="Live SEC EDGAR company profile & recent filings",
        description=(
            "Live public company metadata (CIK, SIC, exchanges, category, addresses, former names) "
            "and recent SEC filings from the official SEC EDGAR JSON API."
        ),
        query_params={
            "ticker": {
                "type": "string",
                "required": True,
                "description": "Stock ticker symbol (e.g. AAPL, MSFT, NVDA) or numeric CIK",
                "example": "AAPL",
            }
        },
        output_example={
            "source": "sec_edgar",
            "ticker": "AAPL",
            "cik": "0000320193",
            "name": "Apple Inc.",
            "sic": "3571",
            "exchanges": ["Nasdaq"],
            "recentFilings": [{"form": "10-Q", "filingDate": "2026-08-01"}],
        },
    ),
    "/v1/weather": EndpointPricing(
        path="/v1/weather",
        method="GET",
        amount_atomic="1000",
        price_usd="0.001",
        summary="Live current weather & 3-day forecast via Open-Meteo",
        description=(
            "Live current conditions and 3-day forecast from the free Open-Meteo API. "
            "Pass either 'city' (geocoded automatically) or numeric 'lat' and 'lon'."
        ),
        query_params={
            "city": {
                "type": "string",
                "required": False,
                "description": "City name to geocode (e.g. London, San Francisco, Tokyo)",
                "example": "London",
            },
            "lat": {
                "type": "number",
                "required": False,
                "description": "Latitude (-90 to 90), used with lon",
                "example": 37.77,
            },
            "lon": {
                "type": "number",
                "required": False,
                "description": "Longitude (-180 to 180), used with lat",
                "example": -122.42,
            },
        },
        output_example={
            "source": "open-meteo",
            "location": {"name": "London", "latitude": 51.5085, "longitude": -0.1257},
            "current": {"temperatureC": 11.8, "humidityPct": 73, "windSpeedKmh": 11.2, "condition": "Overcast"},
            "daily": [{"date": "2026-12-25", "tempMinC": 6.1, "tempMaxC": 11.4, "precipitationMm": 0.2}],
        },
    ),
    "/v1/x402-inspect": EndpointPricing(
        path="/v1/x402-inspect",
        method="GET",
        amount_atomic="5000",
        price_usd="0.005",
        summary="SSRF-safe HTTP 402 & x402.json handshake validator",
        description=(
            "Probes a public URL for HTTP 402 x402 v1/v2 compliance, decodes and validates "
            "PAYMENT-REQUIRED header/body, checks accepts[] & CDP Bazaar extension schema, "
            "and fetches /.well-known/x402.json."
        ),
        query_params={
            "url": {
                "type": "string",
                "required": True,
                "description": "Public http/https URL of an x402 endpoint or origin",
                "example": "https://x402-evm-utils.cloud.run/v1/gas",
            }
        },
        output_example={
            "url": "https://x402-evm-utils.cloud.run/v1/gas",
            "httpStatus": 402,
            "x402Detected": True,
            "x402Version": 2,
            "bazaarCompliant": True,
            "wellKnownFound": True,
            "grade": "A",
            "score": 100,
            "issues": [],
        },
    ),
    "/v1/security-headers": EndpointPricing(
        path="/v1/security-headers",
        method="GET",
        amount_atomic="5000",
        price_usd="0.005",
        summary="SSRF-safe TLS & HTTP security headers audit (A-F)",
        description=(
            "Audits a public URL's TLS certificate and HTTP security headers (HSTS, CSP, "
            "X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy) "
            "with actionable findings and a 0-100 score / A-F grade."
        ),
        query_params={
            "url": {
                "type": "string",
                "required": True,
                "description": "Public http/https URL to audit",
                "example": "https://example.com",
            }
        },
        output_example={
            "url": "https://example.com",
            "https": True,
            "score": 75,
            "grade": "C",
            "headers": {"strict-transport-security": {"present": True}},
            "tls": {"protocol": "TLSv1.3", "valid": True},
            "recommendations": ["Add a Content-Security-Policy header."],
        },
    ),
    "/v1/wikipedia": EndpointPricing(
        path="/v1/wikipedia",
        method="GET",
        amount_atomic="1000",
        price_usd="0.001",
        summary="Live Wikipedia article summary & metadata",
        description=(
            "Fetches structured summary, description, extract, thumbnail URL, Wikidata Q-ID, "
            "and canonical link for any English Wikipedia topic via the REST v1 API."
        ),
        query_params={
            "topic": {
                "type": "string",
                "required": True,
                "description": "Wikipedia article title or search topic (e.g. Ethereum, Base_(blockchain))",
                "example": "Ethereum",
            }
        },
        output_example={
            "source": "wikipedia_rest_v1",
            "title": "Ethereum",
            "description": "Decentralized blockchain platform",
            "extract": "Ethereum is a decentralized blockchain with smart contract functionality.",
            "wikibaseItem": "Q16783523",
            "url": "https://en.wikipedia.org/wiki/Ethereum",
        },
    ),
    "/v1/sanctions-check": EndpointPricing(
        path="/v1/sanctions-check",
        method="GET",
        amount_atomic="2000",
        price_usd="0.002",
        summary="Live OFAC SDN wallet & entity sanctions screening",
        description=(
            "Screens an EVM/crypto wallet address (0x..., BTC, TRX, etc.) or entity/person name "
            "against the official U.S. Treasury OFAC SDN list (cached in memory, refreshed every 6h)."
        ),
        query_params={
            "query": {
                "type": "string",
                "required": True,
                "description": "Wallet address (e.g. 0x...) or entity/person name to screen",
                "example": "0x8589427373D6D84E98730D7795D8f6f8731FDA16",
            }
        },
        output_example={
            "source": "us_treasury_ofac_sdn",
            "query": "0x460eFd101639f1D69E7B82432F3Aa2D177632f2c",
            "queryType": "evm_address",
            "sanctioned": False,
            "matchCount": 0,
            "matches": [],
            "datasetRows": 19636,
        },
    ),
    "/v1/hyperliquid-indicators": EndpointPricing(
        path="/v1/hyperliquid-indicators",
        method="GET",
        amount_atomic="3000",
        price_usd="0.003",
        summary="Live Hyperliquid perp candles & TA indicators (RSI/EMA/MACD/BB)",
        description=(
            "Fetches live OHLCV candles from Hyperliquid public Info API and computes deterministic "
            "RSI(14), EMA(9/21/50), SMA(20), MACD(12,26,9), Bollinger Bands(20,2), ATR(14), "
            "period return, and trend signal."
        ),
        query_params={
            "coin": {
                "type": "string",
                "required": False,
                "description": "Hyperliquid perp ticker symbol (e.g. BTC, ETH, SOL, HYPE; default: BTC)",
                "example": "BTC",
            },
            "interval": {
                "type": "string",
                "required": False,
                "description": "Candle interval: 5m, 15m, 1h (default), 4h, or 1d",
                "example": "1h",
            },
        },
        output_example={
            "source": "hyperliquid_info_api",
            "coin": "BTC",
            "interval": "1h",
            "lastClose": 50448.0,
            "indicators": {
                "rsi14": 54.21,
                "ema9": 50310.5,
                "ema21": 50120.8,
                "macd": {"line": 112.4, "signal": 88.1, "histogram": 24.3},
                "bollingerBands20": {"upper": 51200.0, "middle": 50200.0, "lower": 49200.0},
                "atr14": 340.5,
            },
            "signal": "bullish",
        },
    ),
}


@dataclass(frozen=True)
class Settings:
    service_name: str = field(
        default_factory=lambda: os.getenv("X402_SERVICE_NAME", "Base Intel x402 API")
    )
    service_version: str = "1.2.0"
    pay_to: str = field(
        default_factory=lambda: os.getenv("X402_PAY_TO", DEFAULT_PAY_TO)
    )
    network: str = field(
        default_factory=lambda: os.getenv("X402_NETWORK", BASE_NETWORK_CAIP2)
    )
    asset: str = field(
        default_factory=lambda: os.getenv("X402_ASSET", BASE_USDC_ADDRESS)
    )
    facilitator_url: str = field(
        default_factory=lambda: (
            os.getenv("X402_FACILITATOR_URL")
            or os.getenv("FACILITATOR_URL")
            or DEFAULT_FACILITATOR_URL
        ).rstrip("/")
    )
    facilitator_auth_token: str | None = field(
        default_factory=lambda: os.getenv("X402_FACILITATOR_AUTH_TOKEN") or None
    )
    facilitator_timeout_s: float = field(
        default_factory=lambda: float(os.getenv("X402_FACILITATOR_TIMEOUT_S", "12"))
    )
    require_settle: bool = field(
        default_factory=lambda: os.getenv("X402_REQUIRE_SETTLE", "true").lower()
        in {"1", "true", "yes"}
    )
    max_timeout_seconds: int = field(
        default_factory=lambda: int(os.getenv("X402_MAX_TIMEOUT_SECONDS", "60"))
    )
    public_base_url: str | None = field(
        default_factory=lambda: (os.getenv("X402_PUBLIC_BASE_URL") or "").rstrip("/")
        or None
    )
    rpc_timeout_s: float = field(
        default_factory=lambda: float(os.getenv("RPC_TIMEOUT_S", "6"))
    )
    http_timeout_s: float = field(
        default_factory=lambda: float(os.getenv("HTTP_FETCH_TIMEOUT_S", "8"))
    )
    enable_sourcify: bool = field(
        default_factory=lambda: os.getenv("ENABLE_SOURCIFY", "true").lower()
        in {"1", "true", "yes"}
    )
