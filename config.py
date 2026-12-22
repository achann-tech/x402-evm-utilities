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

# Public x402 facilitator (override with CDP or custom facilitator in production)
DEFAULT_FACILITATOR_URL = "https://x402.org/facilitator"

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
}


@dataclass(frozen=True)
class Settings:
    service_name: str = field(
        default_factory=lambda: os.getenv("X402_SERVICE_NAME", "Base Intel x402 API")
    )
    service_version: str = "1.0.0"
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
        default_factory=lambda: os.getenv(
            "X402_FACILITATOR_URL", DEFAULT_FACILITATOR_URL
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
