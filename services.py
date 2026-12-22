"""Live-data on-chain intelligence and deterministic bounty scoring services."""

from __future__ import annotations

import ipaddress
import json
import re
import socket
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from html import unescape
from typing import Any

from .config import CHAINS, ChainConfig, Settings
from .rpc import (
    EIP1967_ADMIN_SLOT,
    EIP1967_BEACON_SLOT,
    EIP1967_IMPL_SLOT,
    SEL_DECIMALS,
    SEL_NAME,
    SEL_OWNER,
    SEL_SYMBOL,
    SEL_TOTAL_SUPPLY,
    ZOS_IMPL_SLOT,
    RpcError,
    decode_abi_address,
    decode_abi_string,
    decode_abi_uint256,
    encode_balance_of,
    fetch_eth_usd_price,
    hex_to_int,
    is_valid_address,
    normalize_address,
    rpc_call,
    safe_eth_call,
)

# Bytecode 4-byte PUSH4 selector signatures (0x63 <4 bytes>) for risk/capability heuristics
HEURISTIC_SELECTORS: dict[str, tuple[str, int, str]] = {
    "mint_to": ("6340c10f19", 18, "has_mint_selector"),
    "mint_amount": ("63a0712d68", 18, "has_mint_selector"),
    "pause": ("638456cb59", 12, "has_pause_selector"),
    "unpause": ("633f4ba83a", 0, "has_unpause_selector"),
    "blacklist": ("63f9f92be4", 20, "has_blacklist_selector"),
    "add_to_blacklist": ("6344337ea1", 20, "has_blacklist_selector"),
    "freeze": ("638d1fdf2f", 18, "has_freeze_selector"),
    "set_fee": ("6369fe0e2d", 15, "has_fee_setter"),
    "set_tax_fee": ("63061c82d0", 15, "has_fee_setter"),
    "transfer_ownership": ("63f2fde38b", 0, "has_transfer_ownership"),
    "renounce_ownership": ("63715018a6", 0, "has_renounce_ownership"),
    "upgrade_to": ("633659cfe6", 10, "has_upgrade_selector"),
    "upgrade_to_and_call": ("634f1ef286", 10, "has_upgrade_selector"),
    "eip3009_transfer_auth": ("63e3ee160e", 0, "supports_eip3009"),
    "eip2612_permit": ("63d505accf", 0, "supports_eip2612_permit"),
}

MAX_BOUNTY_BODY_BYTES = 512 * 1024
MAX_REDIRECTS = 3

GITHUB_ISSUE_RE = re.compile(
    r"^https?://(?:www\.)?github\.com/([^/\s]+)/([^/\s]+)/issues/(\d+)/?(?:[?#].*)?$"
)
USD_RE = re.compile(
    r"(?:\$|USD\s*|USDC\s*)(\d{1,3}(?:,\d{3})*(?:\.\d{1,2})?|\d+(?:\.\d{1,2})?)\s*(k|K)?",
    re.IGNORECASE,
)
TOKEN_USD_SUFFIX_RE = re.compile(
    r"(\d{1,3}(?:,\d{3})*(?:\.\d{1,2})?|\d+(?:\.\d{1,2})?)\s*(k|K)?\s*(?:USDC|USDT|USD|DAI)\b",
    re.IGNORECASE,
)
ETH_AMOUNT_RE = re.compile(
    r"(\d+(?:\.\d{1,4})?)\s*(?:ETH|WETH)\b",
    re.IGNORECASE,
)
HTML_TAG_RE = re.compile(r"<(?:script|style)[^>]*>.*?</(?:script|style)>|<[^>]+>", re.S | re.I)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _fetch_chain_gas(chain: ChainConfig, eth_usd: float, timeout_s: float) -> dict[str, Any]:
    gas_price_hex, rpc_used, latency_ms = rpc_call(
        chain, "eth_gasPrice", [], timeout_s=timeout_s
    )
    gas_price_wei = hex_to_int(gas_price_hex)

    # Best-effort block fetch for baseFeePerGas and blockNumber
    base_fee_wei = gas_price_wei
    block_number = None
    try:
        block, _, _ = rpc_call(
            chain, "eth_getBlockByNumber", ["latest", False], timeout_s=timeout_s
        )
        if isinstance(block, dict):
            block_number = hex_to_int(block.get("number"))
            if block.get("baseFeePerGas"):
                base_fee_wei = hex_to_int(block["baseFeePerGas"])
    except RpcError:
        pass

    # Best-effort priority fee
    priority_fee_wei = max(0, gas_price_wei - base_fee_wei)
    try:
        prio_hex, _, _ = rpc_call(
            chain, "eth_maxPriorityFeePerGas", [], timeout_s=timeout_s
        )
        priority_fee_wei = hex_to_int(prio_hex)
    except RpcError:
        pass

    effective_wei = max(gas_price_wei, base_fee_wei + priority_fee_wei)
    gwei = 1_000_000_000

    def cost_usd(gas_units: int) -> float:
        eth_cost = (effective_wei * gas_units) / 1e18
        return round(eth_cost * eth_usd, 6)

    return {
        "chainId": chain.chain_id,
        "caip2": chain.caip2,
        "name": chain.name,
        "blockNumber": block_number,
        "baseFeeGwei": round(base_fee_wei / gwei, 6),
        "priorityFeeGwei": round(priority_fee_wei / gwei, 6),
        "gasPriceGwei": round(gas_price_wei / gwei, 6),
        "totalGasGwei": round(effective_wei / gwei, 6),
        "estimatedCostUsd": {
            "ethTransfer": cost_usd(21_000),
            "erc20Transfer": cost_usd(65_000),
            "uniswapSwap": cost_usd(150_000),
        },
        "rpcUsed": rpc_used,
        "latencyMs": latency_ms,
    }


def get_gas_snapshot(settings: Settings) -> dict[str, Any]:
    """Fetch live gas metrics across Ethereum, Base, and Arbitrum One."""
    eth_usd, price_source = fetch_eth_usd_price(timeout_s=settings.rpc_timeout_s)
    results: dict[str, Any] = {}
    errors: dict[str, str] = {}

    with ThreadPoolExecutor(max_workers=3) as pool:
        futures = {
            key: pool.submit(_fetch_chain_gas, chain, eth_usd, settings.rpc_timeout_s)
            for key, chain in CHAINS.items()
        }
        for key, fut in futures.items():
            try:
                results[key] = fut.result()
            except Exception as exc:
                errors[key] = str(exc)

    if not results:
        raise RpcError(f"All chain gas queries failed: {errors}")

    cheapest = min(
        results.items(),
        key=lambda item: item[1]["estimatedCostUsd"]["erc20Transfer"],
    )[0]

    out: dict[str, Any] = {
        "fetchedAt": utc_now_iso(),
        "ethUsd": eth_usd,
        "priceSource": price_source,
        "cheapestChain": cheapest,
        "chains": results,
    }
    if errors:
        out["partialErrors"] = errors
    return out


def _check_sourcify(chain_id: int, address: str, timeout_s: float = 4.0) -> str:
    url = (
        f"https://sourcify.dev/server/check-all-by-addresses"
        f"?addresses={urllib.parse.quote(address)}&chainIds={chain_id}"
    )
    req = urllib.request.Request(
        url, headers={"User-Agent": "x402-intel-service/1.0"}
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            data = json.loads(resp.read(64 * 1024).decode("utf-8"))
        if isinstance(data, list) and data:
            chain_ids = data[0].get("chainIds") or []
            for entry in chain_ids:
                if str(entry.get("chainId")) == str(chain_id):
                    status = str(entry.get("status") or "unknown")
                    if status in ("perfect", "partial"):
                        return f"verified_{status}"
                    return "not_verified"
        return "not_verified"
    except Exception:
        return "unknown"


def _scan_bytecode_heuristics(bytecode_hex: str) -> tuple[list[str], int, dict[str, bool]]:
    code = bytecode_hex.lower().removeprefix("0x")
    flags: list[str] = []
    seen_flags: set[str] = set()
    capabilities: dict[str, bool] = {}
    score = 0

    for name, (needle, weight, flag) in HEURISTIC_SELECTORS.items():
        present = needle in code
        capabilities[name] = present
        if present and flag not in seen_flags:
            seen_flags.add(flag)
            flags.append(flag)
            score += weight

    # EIP-1167 minimal proxy prefix
    is_eip1167 = code.startswith("363d3d373d3d3d363d73") and "5af43d82803e903d91602b57fd5bf3" in code
    capabilities["eip1167_minimal_proxy"] = is_eip1167
    return flags, score, capabilities


def check_token(address: str, chain_key: str, settings: Settings) -> dict[str, Any]:
    """Perform live on-chain ERC-20 metadata, proxy, verification, and heuristic risk check."""
    addr = normalize_address(address)
    chain = CHAINS.get(chain_key.lower())
    if chain is None:
        supported = ", ".join(sorted(CHAINS.keys()))
        raise ValueError(f"Unsupported chain {chain_key!r}. Supported: {supported}")

    code_hex, rpc_used, _ = rpc_call(
        chain, "eth_getCode", [addr, "latest"], timeout_s=settings.rpc_timeout_s
    )
    if not isinstance(code_hex, str):
        raise RpcError("Invalid eth_getCode response")
    bytecode = code_hex if code_hex.startswith("0x") else "0x" + code_hex
    bytecode_bytes = max(0, (len(bytecode) - 2) // 2)
    is_contract = bytecode_bytes > 0

    if not is_contract:
        return {
            "fetchedAt": utc_now_iso(),
            "chain": chain.key,
            "chainId": chain.chain_id,
            "address": addr,
            "isContract": False,
            "bytecodeBytes": 0,
            "metadata": None,
            "proxy": {"isProxy": False, "implementation": None, "admin": None, "beacon": None},
            "verification": "not_applicable",
            "capabilities": {},
            "flags": ["not_a_contract_eoa"],
            "riskScore": 100,
            "riskLevel": "critical",
            "verdict": "reject",
            "explorerUrl": f"{chain.explorer_addr_prefix}{addr}",
            "rpcUsed": rpc_used,
        }

    # Fetch ERC-20 metadata + proxy slots concurrently
    with ThreadPoolExecutor(max_workers=8) as pool:
        f_name = pool.submit(safe_eth_call, chain, addr, SEL_NAME, settings.rpc_timeout_s)
        f_symbol = pool.submit(safe_eth_call, chain, addr, SEL_SYMBOL, settings.rpc_timeout_s)
        f_decimals = pool.submit(safe_eth_call, chain, addr, SEL_DECIMALS, settings.rpc_timeout_s)
        f_supply = pool.submit(safe_eth_call, chain, addr, SEL_TOTAL_SUPPLY, settings.rpc_timeout_s)
        f_owner = pool.submit(safe_eth_call, chain, addr, SEL_OWNER, settings.rpc_timeout_s)
        f_impl = pool.submit(
            lambda: rpc_call(
                chain,
                "eth_getStorageAt",
                [addr, EIP1967_IMPL_SLOT, "latest"],
                timeout_s=settings.rpc_timeout_s,
            )[0]
        )
        f_admin = pool.submit(
            lambda: rpc_call(
                chain,
                "eth_getStorageAt",
                [addr, EIP1967_ADMIN_SLOT, "latest"],
                timeout_s=settings.rpc_timeout_s,
            )[0]
        )
        f_beacon = pool.submit(
            lambda: rpc_call(
                chain,
                "eth_getStorageAt",
                [addr, EIP1967_BEACON_SLOT, "latest"],
                timeout_s=settings.rpc_timeout_s,
            )[0]
        )
        f_zos_impl = pool.submit(
            lambda: rpc_call(
                chain,
                "eth_getStorageAt",
                [addr, ZOS_IMPL_SLOT, "latest"],
                timeout_s=settings.rpc_timeout_s,
            )[0]
        )

        name = decode_abi_string(f_name.result())
        symbol = decode_abi_string(f_symbol.result())
        decimals = decode_abi_uint256(f_decimals.result())
        raw_supply = decode_abi_uint256(f_supply.result())
        owner = decode_abi_address(f_owner.result())

        impl_addr = None
        admin_addr = None
        beacon_addr = None
        try:
            impl_addr = decode_abi_address(f_impl.result())
        except Exception:
            pass
        if not impl_addr:
            try:
                impl_addr = decode_abi_address(f_zos_impl.result())
            except Exception:
                pass
        try:
            admin_addr = decode_abi_address(f_admin.result())
        except Exception:
            pass
        try:
            beacon_addr = decode_abi_address(f_beacon.result())
        except Exception:
            pass

    total_supply_formatted: float | None = None
    if raw_supply is not None and decimals is not None and 0 <= decimals <= 36:
        total_supply_formatted = round(raw_supply / (10**decimals), min(decimals, 6))

    # Scan proxy bytecode, and if EIP-1967 implementation exists, also scan implementation bytecode
    flags, heuristic_score, capabilities = _scan_bytecode_heuristics(bytecode)
    is_proxy = bool(impl_addr or beacon_addr or capabilities.get("eip1167_minimal_proxy"))
    impl_bytecode_bytes: int | None = None
    if impl_addr:
        try:
            impl_code, _, _ = rpc_call(
                chain, "eth_getCode", [impl_addr, "latest"], timeout_s=settings.rpc_timeout_s
            )
            if isinstance(impl_code, str) and len(impl_code) > 2:
                impl_bytecode_bytes = (len(impl_code) - 2) // 2
                impl_flags, impl_score, impl_caps = _scan_bytecode_heuristics(impl_code)
                for f in impl_flags:
                    if f not in flags:
                        flags.append(f)
                heuristic_score = max(heuristic_score, impl_score)
                for k, v in impl_caps.items():
                    capabilities[k] = capabilities.get(k, False) or v
        except RpcError:
            pass

    risk_score = heuristic_score
    if is_proxy:
        if "upgradeable_proxy" not in flags:
            flags.append("upgradeable_proxy")
        risk_score += 12
    if owner:
        flags.append("has_active_owner")
        risk_score += 8
    if name is None or symbol is None or decimals is None:
        flags.append("incomplete_erc20_metadata")
        risk_score += 20

    verification = (
        _check_sourcify(chain.chain_id, impl_addr or addr)
        if settings.enable_sourcify
        else "skipped"
    )
    if verification == "not_verified":
        flags.append("unverified_on_sourcify")
        risk_score += 10

    is_canonical_usdc = addr == chain.usdc_address.lower()
    if is_canonical_usdc:
        flags.append("canonical_circle_usdc")
        # Canonical USDC is upgradeable/mintable/pausable/blacklistable by design; note it clearly
        risk_score = min(risk_score, 20)

    risk_score = max(0, min(100, risk_score))
    if risk_score < 25:
        risk_level, verdict = "low", "pass"
    elif risk_score < 50:
        risk_level, verdict = "medium", "caution"
    elif risk_score < 75:
        risk_level, verdict = "high", "warn"
    else:
        risk_level, verdict = "critical", "reject"

    return {
        "fetchedAt": utc_now_iso(),
        "chain": chain.key,
        "chainId": chain.chain_id,
        "address": addr,
        "isContract": True,
        "bytecodeBytes": bytecode_bytes,
        "metadata": {
            "name": name,
            "symbol": symbol,
            "decimals": decimals,
            "totalSupplyRaw": str(raw_supply) if raw_supply is not None else None,
            "totalSupply": total_supply_formatted,
            "owner": owner,
            "isCanonicalUsdc": is_canonical_usdc,
        },
        "proxy": {
            "isProxy": is_proxy,
            "implementation": impl_addr,
            "implementationBytecodeBytes": impl_bytecode_bytes,
            "admin": admin_addr,
            "beacon": beacon_addr,
        },
        "verification": verification,
        "capabilities": capabilities,
        "flags": sorted(set(flags)),
        "riskScore": risk_score,
        "riskLevel": risk_level,
        "verdict": verdict,
        "note": (
            "Heuristic static preflight only (not a formal smart contract audit). "
            "Sourcify check covers Sourcify index only."
        ),
        "explorerUrl": f"{chain.explorer_addr_prefix}{addr}",
        "rpcUsed": rpc_used,
    }


def _fetch_wallet_chain(chain: ChainConfig, address: str, eth_usd: float, timeout_s: float) -> dict[str, Any]:
    eth_hex, rpc_used, latency_ms = rpc_call(
        chain, "eth_getBalance", [address, "latest"], timeout_s=timeout_s
    )
    eth_wei = hex_to_int(eth_hex)
    eth_bal = eth_wei / 1e18

    nonce_hex, _, _ = rpc_call(
        chain, "eth_getTransactionCount", [address, "latest"], timeout_s=timeout_s
    )
    nonce = hex_to_int(nonce_hex)

    usdc_hex = safe_eth_call(chain, chain.usdc_address, encode_balance_of(address), timeout_s=timeout_s)
    usdc_raw = decode_abi_uint256(usdc_hex) or 0
    usdc_bal = usdc_raw / 1e6

    code_hex = "0x"
    try:
        res_code, _, _ = rpc_call(chain, "eth_getCode", [address, "latest"], timeout_s=timeout_s)
        if isinstance(res_code, str):
            code_hex = res_code
    except RpcError:
        pass
    is_contract = len(code_hex) > 2

    usd_est = eth_bal * eth_usd + usdc_bal
    return {
        "chainId": chain.chain_id,
        "caip2": chain.caip2,
        "name": chain.name,
        "ethBalance": round(eth_bal, 8),
        "ethBalanceWei": str(eth_wei),
        "usdcBalance": round(usdc_bal, 6),
        "usdcBalanceRaw": str(usdc_raw),
        "usdcContract": chain.usdc_address,
        "nonce": nonce,
        "isContract": is_contract,
        "usdEstimate": round(usd_est, 2),
        "explorerUrl": f"{chain.explorer_addr_prefix}{address}",
        "rpcUsed": rpc_used,
        "latencyMs": latency_ms,
    }


def get_wallet_snapshot(address: str, settings: Settings) -> dict[str, Any]:
    """Fetch cross-chain ETH balance, USDC balance, and nonce across Ethereum, Base, and Arbitrum."""
    addr = normalize_address(address)
    eth_usd, price_source = fetch_eth_usd_price(timeout_s=settings.rpc_timeout_s)
    chains_out: dict[str, Any] = {}
    errors: dict[str, str] = {}

    with ThreadPoolExecutor(max_workers=3) as pool:
        futures = {
            key: pool.submit(_fetch_wallet_chain, chain, addr, eth_usd, settings.rpc_timeout_s)
            for key, chain in CHAINS.items()
        }
        for key, fut in futures.items():
            try:
                chains_out[key] = fut.result()
            except Exception as exc:
                errors[key] = str(exc)

    if not chains_out:
        raise RpcError(f"All wallet snapshot RPC calls failed: {errors}")

    total_eth = round(sum(c["ethBalance"] for c in chains_out.values()), 8)
    total_usdc = round(sum(c["usdcBalance"] for c in chains_out.values()), 6)
    total_usd = round(total_eth * eth_usd + total_usdc, 2)
    active_chains = [
        k
        for k, v in chains_out.items()
        if v["ethBalance"] > 0 or v["usdcBalance"] > 0 or v["nonce"] > 0
    ]
    base_usdc = chains_out.get("base", {}).get("usdcBalance", 0)

    out: dict[str, Any] = {
        "fetchedAt": utc_now_iso(),
        "address": addr,
        "ethUsd": eth_usd,
        "priceSource": price_source,
        "chains": chains_out,
        "totals": {
            "eth": total_eth,
            "usdc": total_usdc,
            "usdEstimate": total_usd,
            "activeChains": active_chains,
            "x402Ready": bool(base_usdc > 0),
        },
    }
    if errors:
        out["partialErrors"] = errors
    return out


def validate_public_http_url(url: str) -> str:
    """Validate URL scheme/host and reject SSRF targets (private, loopback, link-local, etc.)."""
    if not isinstance(url, str) or len(url) > 2048:
        raise ValueError("Invalid URL")
    parsed = urllib.parse.urlparse(url.strip())
    if parsed.scheme not in ("http", "https"):
        raise ValueError("URL scheme must be http or https")
    if parsed.username or parsed.password:
        raise ValueError("URLs with embedded credentials are not allowed")
    hostname = parsed.hostname
    if not hostname:
        raise ValueError("URL must include a hostname")

    lower_host = hostname.lower()
    if lower_host in ("localhost", "metadata.google.internal", "metadata.goog"):
        raise ValueError("Target host is not allowed")

    def _check_ip(ip_str: str) -> None:
        ip = ipaddress.ip_address(ip_str)
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        ):
            raise ValueError(f"Target IP {ip_str} is not a public address")

    # Direct IP literal check
    try:
        _check_ip(hostname)
    except ValueError as exc:
        if "not a public address" in str(exc):
            raise

    # DNS resolution check (all returned addresses must be public)
    try:
        infos = socket.getaddrinfo(hostname, parsed.port or (443 if parsed.scheme == "https" else 80))
    except socket.gaierror as exc:
        raise ValueError(f"Cannot resolve hostname {hostname!r}: {exc}") from exc

    if not infos:
        raise ValueError(f"No DNS records for hostname {hostname!r}")
    for info in infos:
        ip_str = info[4][0]
        _check_ip(ip_str)

    return url.strip()


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _safe_fetch_url(url: str, timeout_s: float = 8.0) -> tuple[str, str, int]:
    """Fetch a public URL with manual SSRF-checked redirects and size cap."""
    current = validate_public_http_url(url)
    opener = urllib.request.build_opener(_NoRedirectHandler())

    for _ in range(MAX_REDIRECTS + 1):
        req = urllib.request.Request(
            current,
            headers={
                "User-Agent": "x402-bounty-scorer/1.0 (+https://x402.org)",
                "Accept": "application/json, text/html, text/plain;q=0.9",
            },
        )
        try:
            with opener.open(req, timeout=timeout_s) as resp:
                content_type = resp.headers.get("Content-Type", "text/plain")
                raw = resp.read(MAX_BOUNTY_BODY_BYTES)
                status = getattr(resp, "status", 200)
                return raw.decode("utf-8", errors="replace"), content_type, status
        except urllib.error.HTTPError as exc:
            if exc.code in (301, 302, 303, 307, 308):
                loc = exc.headers.get("Location")
                if not loc:
                    raise RpcError(f"Redirect without Location header from {current}") from exc
                next_url = urllib.parse.urljoin(current, loc)
                current = validate_public_http_url(next_url)
                continue
            raise RpcError(f"Target returned HTTP {exc.code}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise RpcError(f"Failed to fetch target URL: {exc}") from exc

    raise RpcError("Too many redirects fetching target URL")


def _extract_rewards_usd(text: str, eth_usd: float | None = None) -> list[float]:
    amounts: list[float] = []
    for match in USD_RE.finditer(text):
        val = float(match.group(1).replace(",", ""))
        if match.group(2):
            val *= 1000.0
        if 1 <= val <= 10_000_000:
            amounts.append(round(val, 2))
    for match in TOKEN_USD_SUFFIX_RE.finditer(text):
        val = float(match.group(1).replace(",", ""))
        if match.group(2):
            val *= 1000.0
        if 1 <= val <= 10_000_000:
            amounts.append(round(val, 2))
    if eth_usd:
        for match in ETH_AMOUNT_RE.finditer(text):
            eth_val = float(match.group(1))
            if 0.001 <= eth_val <= 1000:
                amounts.append(round(eth_val * eth_usd, 2))
    return sorted(set(amounts), reverse=True)


def score_bounty_content(
    url: str,
    text: str,
    content_type: str = "text/plain",
    github_issue: dict[str, Any] | None = None,
    eth_usd: float | None = None,
) -> dict[str, Any]:
    """Deterministic bounty risk and ROI scorer (pure function for easy testing)."""
    if "html" in content_type.lower():
        clean_text = unescape(HTML_TAG_RE.sub(" ", text))
    else:
        clean_text = text
    clean_text = re.sub(r"\s+", " ", clean_text).strip()
    lower = clean_text.lower()

    # Detect reward amounts
    rewards = _extract_rewards_usd(clean_text, eth_usd=eth_usd)
    reward_usd = rewards[0] if rewards else 0.0

    reasoning: list[str] = []
    scam_flags: list[str] = []

    # Payout clarity (0..25)
    payout_clarity = 0
    payout_signals = [
        ("escrow", 8),
        ("usdc", 6),
        ("on-chain", 5),
        ("onchain", 5),
        ("payout", 4),
        ("paid on merge", 7),
        ("smart contract", 4),
        ("bounty", 3),
        ("base", 2),
        ("stripe", 4),
    ]
    for term, pts in payout_signals:
        if term in lower:
            payout_clarity += pts
    if "exposure" in lower or "unpaid" in lower or "volunteer" in lower:
        payout_clarity -= 15
        reasoning.append("Mentions unpaid/volunteer/exposure compensation.")
    if "future token" in lower or "revenue share" in lower:
        payout_clarity -= 8
        scam_flags.append("speculative_future_token_payout")
    payout_clarity = max(0, min(25, payout_clarity))

    # Scope clarity (0..25)
    scope_clarity = 0
    scope_signals = [
        ("acceptance criteria", 8),
        ("deliverable", 6),
        ("repro", 5),
        ("unit test", 6),
        ("pull request", 5),
        ("requirements", 5),
        ("endpoint", 4),
        ("deadline", 3),
        ("in scope", 6),
        ("out of scope", 4),
        ("severity", 4),
    ]
    for term, pts in scope_signals:
        if term in lower:
            scope_clarity += pts
    if len(clean_text) > 500:
        scope_clarity += 3
    scope_clarity = max(0, min(25, scope_clarity))

    # Scam / safety risk flags
    scam_patterns = [
        ("deposit required", "upfront_deposit_requested"),
        ("pay a fee", "upfront_fee_requested"),
        ("seed phrase", "requests_seed_phrase"),
        ("private key", "requests_private_key"),
        ("dm me on telegram", "off_platform_telegram_dm"),
        ("whatsapp", "off_platform_whatsapp"),
        ("connect wallet to claim", "wallet_drain_phishing_cue"),
        ("guaranteed return", "guaranteed_return_claim"),
        ("send eth to verify", "advance_fee_scam_cue"),
        ("airdrop claim", "unverified_airdrop_cue"),
    ]
    for phrase, flag in scam_patterns:
        if phrase in lower:
            scam_flags.append(flag)

    # Competition risk
    comments = 0
    state = "unknown"
    if github_issue:
        comments = int(github_issue.get("comments") or 0)
        state = str(github_issue.get("state") or "unknown")
        labels = [str(l.get("name", "")).lower() for l in (github_issue.get("labels") or []) if isinstance(l, dict)]
        if state == "closed":
            reasoning.append("GitHub issue is already closed.")
        if any("bounty" in l or "reward" in l for l in labels):
            payout_clarity = min(25, payout_clarity + 6)
            reasoning.append("GitHub issue carries bounty/reward label.")
    else:
        claim_mentions = len(re.findall(r"\b(?:attempting|claiming|/attempt|/claim|submitted pr)\b", lower))
        comments = claim_mentions

    if comments == 0:
        competition_risk = "low"
        comp_penalty = 0
    elif comments <= 5:
        competition_risk = "medium"
        comp_penalty = 8
    else:
        competition_risk = "high"
        comp_penalty = 18

    # Effort estimation heuristic (hours)
    if any(k in lower for k in ("smart contract audit", "consensus", "zero-knowledge", "zk circuit", "compiler")):
        est_hours = 16.0
    elif any(k in lower for k in ("full-stack", "sdk", "protocol", "integration", "refactor")):
        est_hours = 8.0
    elif any(k in lower for k in ("typo", "readme", "docs", "documentation", "one-line")):
        est_hours = 1.0
    else:
        est_hours = 4.0

    implied_hourly = round(reward_usd / est_hours, 2) if reward_usd > 0 else 0.0

    # Risk score (0-100, lower is better)
    risk_score = 15
    risk_score += len(scam_flags) * 25
    risk_score += comp_penalty
    if reward_usd == 0:
        risk_score += 20
        reasoning.append("No explicit monetary reward detected.")
    if payout_clarity < 10:
        risk_score += 12
        reasoning.append("Low payout mechanism clarity.")
    if scope_clarity < 10:
        risk_score += 10
        reasoning.append("Sparse technical scope or acceptance criteria.")
    if state == "closed":
        risk_score += 40
    risk_score = max(0, min(100, risk_score))

    # ROI score (0-100, higher is better)
    reward_pts = 0
    if implied_hourly >= 100:
        reward_pts = 45
    elif implied_hourly >= 50:
        reward_pts = 35
    elif implied_hourly >= 25:
        reward_pts = 25
    elif implied_hourly >= 10:
        reward_pts = 15
    elif reward_usd > 0:
        reward_pts = 8

    roi_score = reward_pts + payout_clarity + scope_clarity - comp_penalty - (len(scam_flags) * 30)
    if state == "closed":
        roi_score = min(roi_score, 10)
    roi_score = max(0, min(100, roi_score))

    if scam_flags or state == "closed" or risk_score >= 65 or roi_score < 30:
        recommendation = "skip"
    elif roi_score >= 60 and risk_score <= 35:
        recommendation = "pursue"
    else:
        recommendation = "caution"

    if reward_usd > 0:
        reasoning.insert(0, f"Detected top reward ~${reward_usd:.2f} USD (est. {est_hours:.1f}h -> ${implied_hourly:.2f}/hr).")
    if scam_flags:
        reasoning.append(f"Flagged {len(scam_flags)} potential scam/risk cue(s).")

    return {
        "scoredAt": utc_now_iso(),
        "url": url,
        "status": state,
        "rewardDetectedUsd": reward_usd,
        "allRewardsDetectedUsd": rewards[:5],
        "estimatedHours": est_hours,
        "impliedHourlyRateUsd": implied_hourly,
        "payoutClarityScore": payout_clarity,
        "scopeClarityScore": scope_clarity,
        "competitionRisk": competition_risk,
        "commentOrAttemptSignals": comments,
        "scamRiskFlags": sorted(set(scam_flags)),
        "roiScore": roi_score,
        "riskScore": risk_score,
        "recommendation": recommendation,
        "reasoning": reasoning,
        "contentBytesAnalyzed": len(clean_text),
    }


def score_bounty_url(url: str, settings: Settings) -> dict[str, Any]:
    """Fetch a public bounty URL (or GitHub issue API) and return deterministic ROI/risk score."""
    validated = validate_public_http_url(url)

    # Best-effort live ETH/USD for converting ETH-denominated bounties
    eth_usd: float | None = None
    try:
        eth_usd, _ = fetch_eth_usd_price(timeout_s=3.0)
    except Exception:
        eth_usd = None

    gh_match = GITHUB_ISSUE_RE.match(validated)
    github_issue: dict[str, Any] | None = None
    if gh_match:
        owner, repo, issue_num = gh_match.groups()
        api_url = f"https://api.github.com/repos/{owner}/{repo}/issues/{issue_num}"
        try:
            body, ctype, _ = _safe_fetch_url(api_url, timeout_s=settings.http_timeout_s)
            parsed = json.loads(body)
            if isinstance(parsed, dict) and "title" in parsed:
                github_issue = parsed
                combined = f"{parsed.get('title', '')}\n\n{parsed.get('body') or ''}"
                return score_bounty_content(
                    validated,
                    combined,
                    content_type="text/plain",
                    github_issue=github_issue,
                    eth_usd=eth_usd,
                )
        except Exception:
            # Fall back to fetching original HTML URL
            pass

    body, ctype, _ = _safe_fetch_url(validated, timeout_s=settings.http_timeout_s)
    return score_bounty_content(
        validated, body, content_type=ctype, github_issue=None, eth_usd=eth_usd
    )
