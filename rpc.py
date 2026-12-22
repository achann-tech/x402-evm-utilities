"""Lightweight zero-dependency JSON-RPC client and minimal ABI helpers."""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request
from typing import Any

from .config import BASE_CHAINLINK_ETH_USD, CHAINS, ChainConfig

ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
HEX_RE = re.compile(r"^0x[0-9a-fA-F]*$")

# Common 4-byte function selectors
SEL_NAME = "0x06fdde03"  # name()
SEL_SYMBOL = "0x95d89b41"  # symbol()
SEL_DECIMALS = "0x313ce567"  # decimals()
SEL_TOTAL_SUPPLY = "0x18160ddd"  # totalSupply()
SEL_BALANCE_OF = "0x70a08231"  # balanceOf(address)
SEL_OWNER = "0x8da5cb5b"  # owner()
SEL_LATEST_ROUND_DATA = "0xfeaf968c"  # latestRoundData()

# EIP-1967 proxy storage slots
EIP1967_IMPL_SLOT = (
    "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
)
EIP1967_ADMIN_SLOT = (
    "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103"
)
EIP1967_BEACON_SLOT = (
    "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50"
)
# ZeppelinOS / Centre FiatTokenProxy (used by canonical USDC)
ZOS_IMPL_SLOT = (
    "0x7050c9e0f4ca769c69bd3a8ef740bc37934f8e2c036e5a723fd8ee048ed3f8c3"
)

ZERO_ADDRESS = "0x" + "0" * 40


class RpcError(RuntimeError):
    """Raised when all configured RPC endpoints fail for a call."""


def is_valid_address(address: str) -> bool:
    return bool(isinstance(address, str) and ADDRESS_RE.match(address))


def normalize_address(address: str) -> str:
    if not is_valid_address(address):
        raise ValueError(f"Invalid EVM address: {address!r}")
    return address.lower()


def encode_address_arg(address: str) -> str:
    clean = normalize_address(address)[2:]
    return clean.rjust(64, "0")


def encode_balance_of(account: str) -> str:
    return SEL_BALANCE_OF + encode_address_arg(account)


def hex_to_int(value: str | None) -> int:
    if not value or value == "0x":
        return 0
    return int(value, 16)


def decode_abi_uint256(hex_data: str | None) -> int | None:
    if not hex_data or not HEX_RE.match(hex_data):
        return None
    raw = hex_data[2:]
    if len(raw) < 64:
        return None
    return int(raw[:64], 16)


def decode_abi_address(hex_data: str | None) -> str | None:
    if not hex_data or not HEX_RE.match(hex_data):
        return None
    raw = hex_data[2:]
    if len(raw) < 64:
        return None
    addr = "0x" + raw[24:64].lower()
    if addr == ZERO_ADDRESS:
        return None
    return addr


def decode_abi_string(hex_data: str | None) -> str | None:
    """Decode ABI-encoded dynamic string or legacy bytes32 string."""
    if not hex_data or not HEX_RE.match(hex_data):
        return None
    raw = hex_data[2:]
    if not raw:
        return None
    try:
        # Standard dynamic ABI string: offset (32B) + length (32B) + utf8 bytes
        if len(raw) >= 128:
            offset = int(raw[0:64], 16)
            if offset == 32:
                length = int(raw[64:128], 16)
                end = 128 + length * 2
                if length <= 1024 and len(raw) >= end:
                    text = bytes.fromhex(raw[128:end]).decode("utf-8", errors="replace")
                    return text.strip("\x00").strip() or None
        # Fallback: bytes32 fixed-length string (e.g., MKR)
        if len(raw) == 64:
            text = bytes.fromhex(raw).rstrip(b"\x00").decode("utf-8", errors="replace")
            cleaned = "".join(ch for ch in text if ch.isprintable()).strip()
            return cleaned or None
    except ValueError:
        return None
    return None


def decode_chainlink_price(hex_data: str | None, decimals: int = 8) -> float | None:
    """Decode AggregatorV3Interface.latestRoundData() answer field (word index 1)."""
    if not hex_data or not HEX_RE.match(hex_data):
        return None
    raw = hex_data[2:]
    if len(raw) < 64 * 2:
        return None
    answer = int(raw[64:128], 16)
    # Signed int256 handling
    if answer >= 1 << 255:
        answer -= 1 << 256
    if answer <= 0:
        return None
    return answer / (10**decimals)


def rpc_call(
    chain: ChainConfig,
    method: str,
    params: list[Any],
    timeout_s: float = 6.0,
    rpcs_override: tuple[str, ...] | None = None,
) -> tuple[Any, str, float]:
    """Execute a JSON-RPC call with automatic failover across public endpoints.

    Returns (result, rpc_url_used, latency_ms).
    """
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    ).encode("utf-8")
    errors: list[str] = []
    endpoints = rpcs_override if rpcs_override is not None else chain.rpcs

    for url in endpoints:
        start = time.monotonic()
        req = urllib.request.Request(
            url,
            data=payload,
            headers={
                "Content-Type": "application/json",
                "User-Agent": "x402-intel-service/1.0",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                raw_body = resp.read(2 * 1024 * 1024)
            data = json.loads(raw_body.decode("utf-8"))
            if "error" in data and data["error"] is not None:
                errors.append(f"{url}: rpc error {data['error']}")
                continue
            if "result" not in data:
                errors.append(f"{url}: missing result field")
                continue
            elapsed_ms = round((time.monotonic() - start) * 1000, 1)
            return data["result"], url, elapsed_ms
        except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
            errors.append(f"{url}: {type(exc).__name__}: {exc}")
            continue

    raise RpcError(f"All RPCs failed for {chain.key}.{method}: {'; '.join(errors)}")


def safe_eth_call(
    chain: ChainConfig, to: str, data: str, timeout_s: float = 6.0
) -> str | None:
    """Best-effort eth_call returning None on revert/error."""
    try:
        result, _, _ = rpc_call(
            chain,
            "eth_call",
            [{"to": to, "data": data}, "latest"],
            timeout_s=timeout_s,
        )
        if isinstance(result, str) and HEX_RE.match(result):
            return result
        return None
    except RpcError:
        return None


def fetch_eth_usd_price(timeout_s: float = 5.0) -> tuple[float, str]:
    """Fetch ETH/USD via on-chain Base Chainlink oracle, falling back to CoinGecko."""
    base_chain = CHAINS["base"]
    try:
        res, _, _ = rpc_call(
            base_chain,
            "eth_call",
            [{"to": BASE_CHAINLINK_ETH_USD, "data": SEL_LATEST_ROUND_DATA}, "latest"],
            timeout_s=timeout_s,
        )
        price = decode_chainlink_price(res, decimals=8)
        if price and 100 < price < 100_000:
            return round(price, 2), "chainlink:base"
    except RpcError:
        pass

    cg_url = (
        "https://api.coingecko.com/api/v3/simple/price"
        "?ids=ethereum&vs_currencies=usd"
    )
    req = urllib.request.Request(
        cg_url, headers={"User-Agent": "x402-intel-service/1.0"}
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            payload = json.loads(resp.read(64 * 1024).decode("utf-8"))
        price = float(payload["ethereum"]["usd"])
        if price > 0:
            return round(price, 2), "coingecko"
    except Exception as exc:
        raise RpcError(f"Failed to fetch ETH/USD price: {exc}") from exc

    raise RpcError("Failed to determine valid ETH/USD price")
