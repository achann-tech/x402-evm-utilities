"""Self-contained test suite for the x402 revenue microservice (no httpx/pytest required).

Run offline tests:
    python3 -m unittest discover -s /home/antigravity/x402_service -v

Run with optional live public RPC smoke tests:
    RUN_LIVE_TESTS=1 python3 -m unittest discover -s /home/antigravity/x402_service -v
"""

from __future__ import annotations

import base64
import json
import os
import sys
import time
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

import anyio

# Ensure parent directory is importable regardless of cwd
ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from x402_service.app import create_app
from x402_service.config import (
    BASE_NETWORK_CAIP2,
    BASE_USDC_ADDRESS,
    CHAINS,
    DEFAULT_PAY_TO,
    ENDPOINT_CATALOG,
    Settings,
)
from x402_service.intel_services import (
    audit_html_accessibility,
    audit_security_headers,
    clean_html_request,
    clean_html_string,
    diff_json_values,
    evaluate_security_headers,
    evaluate_x402_response,
    get_crypto_quotes,
    get_domain_rdap,
    get_federal_spending,
    get_hn_digest,
    get_sec_company_brief,
    get_weather,
    inspect_x402_url,
    normalize_domain,
    normalize_ticker_or_cik,
    parse_crypto_symbols,
    parse_rdap_response,
    parse_sec_submissions,
    validate_html_or_url_body,
)
from x402_service.rpc import (
    RpcError,
    decode_abi_address,
    decode_abi_string,
    decode_abi_uint256,
    decode_chainlink_price,
    encode_balance_of,
)
from x402_service.services import (
    _scan_bytecode_heuristics,
    check_token,
    get_gas_snapshot,
    get_wallet_snapshot,
    score_bounty_content,
    validate_public_http_url,
)
from x402_service.x402 import (
    FacilitatorClient,
    SettleResult,
    VerifyResult,
    b64decode_json,
    b64encode_json,
)


def asgi_request(
    app: Any,
    method: str,
    path: str,
    query_string: str = "",
    headers: dict[str, str] | None = None,
    body: bytes = b"",
) -> tuple[int, dict[str, str], bytes]:
    """Minimal ASGI 3.0 HTTP client for FastAPI testing without httpx."""
    raw_headers = [(b"host", b"api.example.com")]
    for k, v in (headers or {}).items():
        raw_headers.append((k.lower().encode("latin-1"), v.encode("latin-1")))

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "https",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": query_string.encode("ascii"),
        "headers": raw_headers,
        "server": ("api.example.com", 443),
        "client": ("127.0.0.1", 54321),
    }

    status_code = 500
    resp_headers: dict[str, str] = {}
    body_chunks: list[bytes] = []
    sent_request = False

    async def receive() -> dict[str, Any]:
        nonlocal sent_request
        if not sent_request:
            sent_request = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        nonlocal status_code, resp_headers
        if message["type"] == "http.response.start":
            status_code = int(message["status"])
            for k, v in message.get("headers", []):
                resp_headers[k.decode("latin-1").lower()] = v.decode("latin-1")
        elif message["type"] == "http.response.body":
            body_chunks.append(message.get("body", b""))

    anyio.run(app, scope, receive, send)
    return status_code, resp_headers, b"".join(body_chunks)


def asgi_get(
    app: Any,
    path: str,
    query_string: str = "",
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    return asgi_request(app, "GET", path, query_string=query_string, headers=headers)


def asgi_post(
    app: Any,
    path: str,
    json_body: Any = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    hdrs = dict(headers or {})
    body_bytes = b""
    if json_body is not None:
        body_bytes = json.dumps(json_body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    return asgi_request(app, "POST", path, headers=hdrs, body=body_bytes)


def make_valid_payment_header(
    pay_to: str = DEFAULT_PAY_TO,
    amount: str = "2000",
    network: str = BASE_NETWORK_CAIP2,
    scheme: str = "exact",
    version: int = 2,
    valid_before_offset: int = 300,
) -> str:
    if version == 2:
        payload = {
            "x402Version": 2,
            "accepted": {"scheme": scheme, "network": network},
            "payload": {
                "signature": "0x" + "ab" * 65,
                "authorization": {
                    "from": "0x" + "11" * 20,
                    "to": pay_to,
                    "value": amount,
                    "validAfter": "0",
                    "validBefore": str(int(time.time()) + valid_before_offset),
                    "nonce": "0x" + "22" * 32,
                },
            },
        }
    else:
        payload = {
            "x402Version": 1,
            "scheme": scheme,
            "network": network,
            "payload": {
                "signature": "0x" + "ab" * 65,
                "authorization": {
                    "from": "0x" + "11" * 20,
                    "to": pay_to,
                    "value": amount,
                    "validAfter": "0",
                    "validBefore": str(int(time.time()) + valid_before_offset),
                    "nonce": "0x" + "22" * 32,
                },
            },
        }
    return b64encode_json(payload)


class StubFacilitator(FacilitatorClient):
    """Configurable facilitator stub recording /verify and /settle invocations."""

    def __init__(
        self,
        settings: Settings,
        verify_result: VerifyResult | None = None,
        settle_result: SettleResult | None = None,
    ) -> None:
        super().__init__(settings)
        self.verify_result = verify_result or VerifyResult(
            is_valid=True, payer="0x" + "11" * 20
        )
        self.settle_result = settle_result or SettleResult(
            success=True,
            transaction="0x" + "cc" * 32,
            network=settings.network,
            payer="0x" + "11" * 20,
        )
        self.verify_calls: list[dict[str, Any]] = []
        self.settle_calls: list[dict[str, Any]] = []

    def verify(self, payment_payload, endpoint, resource_url):
        self.verify_calls.append(
            {"payload": payment_payload, "path": endpoint.path, "url": resource_url}
        )
        return self.verify_result

    def settle(self, payment_payload, endpoint, resource_url):
        self.settle_calls.append(
            {"payload": payment_payload, "path": endpoint.path, "url": resource_url}
        )
        return self.settle_result


class TestDiscoveryEndpoints(unittest.TestCase):
    def setUp(self) -> None:
        self.settings = Settings(facilitator_url="https://facilitator.test")
        self.app = create_app(self.settings, StubFacilitator(self.settings))

    def test_health(self) -> None:
        status, _, raw = asgi_get(self.app, "/health")
        self.assertEqual(status, 200)
        body = json.loads(raw)
        self.assertEqual(body["status"], "ok")
        self.assertEqual(body["network"], BASE_NETWORK_CAIP2)
        self.assertEqual(body["asset"], BASE_USDC_ADDRESS)
        self.assertEqual(body["payTo"], DEFAULT_PAY_TO)
        self.assertEqual(body["paidEndpoints"], 18)

    def test_index_catalog(self) -> None:
        status, _, raw = asgi_get(self.app, "/")
        self.assertEqual(status, 200)
        body = json.loads(raw)
        self.assertEqual(body["payTo"], DEFAULT_PAY_TO)
        paths = {ep["path"] for ep in body["endpoints"]}
        self.assertEqual(
            paths,
            {
                "/v1/gas",
                "/v1/token-check",
                "/v1/wallet-snapshot",
                "/v1/bounty-score",
                "/v1/crypto-quote",
                "/v1/domain-rdap",
                "/v1/hn-digest",
                "/v1/clean-html",
                "/v1/diff-json",
                "/v1/accessibility-audit",
                "/v1/federal-spending",
                "/v1/sec-company-brief",
                "/v1/weather",
                "/v1/x402-inspect",
                "/v1/security-headers",
                "/v1/wikipedia",
                "/v1/sanctions-check",
                "/v1/hyperliquid-indicators",
            },
        )

    def test_well_known_x402_json_and_alias(self) -> None:
        for path in ("/.well-known/x402.json", "/.well-known/x402"):
            status, _, raw = asgi_get(self.app, path)
            self.assertEqual(status, 200)
            doc = json.loads(raw)
            self.assertEqual(doc["x402Version"], 2)
            self.assertEqual(doc["network"], BASE_NETWORK_CAIP2)
            self.assertEqual(doc["asset"], BASE_USDC_ADDRESS)
            self.assertEqual(doc["payTo"], DEFAULT_PAY_TO)
            self.assertEqual(len(doc["services"]), 18)
            for svc in doc["services"]:
                self.assertEqual(svc["scheme"], "exact")
                self.assertEqual(svc["network"], BASE_NETWORK_CAIP2)
                self.assertEqual(svc["payTo"], DEFAULT_PAY_TO)
                bazaar = svc["extensions"]["bazaar"]
                self.assertTrue(bazaar["discoverable"])
                self.assertIn("input", bazaar["info"])
                self.assertIn("example", bazaar["info"]["output"])

    def test_llms_txt(self) -> None:
        status, headers, raw = asgi_get(self.app, "/llms.txt")
        self.assertEqual(status, 200)
        self.assertIn("text/plain", headers["content-type"])
        text = raw.decode("utf-8")
        self.assertIn(DEFAULT_PAY_TO, text)
        self.assertIn(BASE_USDC_ADDRESS, text)
        for path in ENDPOINT_CATALOG:
            self.assertIn(path, text)

    def test_openapi_enriched(self) -> None:
        status, _, raw = asgi_get(self.app, "/openapi.json")
        self.assertEqual(status, 200)
        schema = json.loads(raw)
        for path, ep in ENDPOINT_CATALOG.items():
            op = schema["paths"][path][ep.method.lower()]
            self.assertIn("402", op["responses"])
            pay_info = op["x-payment-info"]
            self.assertEqual(pay_info["network"], BASE_NETWORK_CAIP2)
            self.assertEqual(pay_info["payTo"], DEFAULT_PAY_TO)
            self.assertEqual(pay_info["amount"], ep.amount_atomic)
            self.assertIn("x-bazaar", op)
            if ep.method == "POST":
                self.assertIn("requestBody", op)


class TestX402ProtocolAndFailClosed(unittest.TestCase):
    def setUp(self) -> None:
        self.settings = Settings(facilitator_url="https://facilitator.test")

    def test_unpaid_requests_return_exact_402_schema(self) -> None:
        stub = StubFacilitator(self.settings)
        app = create_app(self.settings, stub)
        for path, ep in ENDPOINT_CATALOG.items():
            status, headers, raw = asgi_request(app, ep.method, path)
            self.assertEqual(status, 402, f"Expected 402 for {ep.method} {path}")
            self.assertIn("payment-required", headers)
            decoded_header = b64decode_json(headers["payment-required"])
            body = json.loads(raw)
            self.assertEqual(decoded_header, body)
            self.assertEqual(body["x402Version"], 2)
            self.assertEqual(body["resource"]["url"], f"https://api.example.com{path}")
            self.assertEqual(len(body["accepts"]), 1)
            accept = body["accepts"][0]
            self.assertEqual(accept["scheme"], "exact")
            self.assertEqual(accept["network"], BASE_NETWORK_CAIP2)
            self.assertEqual(accept["asset"], BASE_USDC_ADDRESS)
            self.assertEqual(accept["payTo"], DEFAULT_PAY_TO)
            self.assertEqual(accept["amount"], ep.amount_atomic)
            self.assertEqual(accept["maxAmountRequired"], ep.amount_atomic)
            self.assertEqual(accept["extra"], {"name": "USD Coin", "version": "2"})
            bazaar = body["extensions"]["bazaar"]
            self.assertTrue(bazaar["discoverable"])
            self.assertEqual(bazaar["info"]["input"]["type"], "http")
            self.assertEqual(bazaar["info"]["input"]["method"], ep.method)
            if ep.method == "POST":
                self.assertEqual(bazaar["info"]["input"]["bodyType"], "json")
            self.assertIn("example", bazaar["info"]["output"])
        self.assertEqual(stub.verify_calls, [])
        self.assertEqual(stub.settle_calls, [])

    def test_rejects_malformed_and_tampered_headers_without_facilitator(self) -> None:
        stub = StubFacilitator(self.settings)
        app = create_app(self.settings, stub)

        bad_headers = [
            "not-base64!!!",
            base64.b64encode(b"[]").decode(),
            make_valid_payment_header(scheme="upto"),
            make_valid_payment_header(network="eip155:1"),
            make_valid_payment_header(pay_to="0x" + "99" * 20),
            make_valid_payment_header(amount="1999"),
            make_valid_payment_header(valid_before_offset=-10),
        ]
        for hdr in bad_headers:
            status, headers, _ = asgi_get(
                app, "/v1/gas", headers={"PAYMENT-SIGNATURE": hdr}
            )
            self.assertEqual(status, 402)
            self.assertIn("payment-required", headers)

        self.assertEqual(stub.verify_calls, [])
        self.assertEqual(stub.settle_calls, [])

    def test_fail_closed_when_facilitator_denies_verify(self) -> None:
        stub = StubFacilitator(
            self.settings,
            verify_result=VerifyResult(is_valid=False, invalid_reason="invalid_signature"),
        )
        app = create_app(self.settings, stub)
        hdr = make_valid_payment_header(amount="2000")
        status, _, raw = asgi_get(app, "/v1/gas", headers={"PAYMENT-SIGNATURE": hdr})
        self.assertEqual(status, 402)
        self.assertIn("invalid_signature", json.loads(raw)["error"])
        self.assertEqual(len(stub.verify_calls), 1)
        self.assertEqual(stub.settle_calls, [])

    def test_fail_closed_when_facilitator_unreachable(self) -> None:
        client = FacilitatorClient(
            Settings(facilitator_url="http://127.0.0.1:9", facilitator_timeout_s=0.5)
        )
        app = create_app(self.settings, client)
        hdr = make_valid_payment_header(amount="2000")
        status, _, raw = asgi_get(app, "/v1/gas", headers={"PAYMENT-SIGNATURE": hdr})
        self.assertEqual(status, 402)
        self.assertIn("facilitator_verify_unavailable", json.loads(raw)["error"])

    def test_fail_closed_when_settle_fails(self) -> None:
        stub = StubFacilitator(
            self.settings,
            verify_result=VerifyResult(is_valid=True, payer="0x" + "11" * 20),
            settle_result=SettleResult(
                success=False,
                network=BASE_NETWORK_CAIP2,
                error_reason="insufficient_funds",
            ),
        )
        app = create_app(self.settings, stub)
        fake_gas = {"ethUsd": 3000.0, "cheapestChain": "base", "chains": {}}
        with patch("x402_service.app.get_gas_snapshot", return_value=fake_gas):
            status, headers, raw = asgi_get(
                app, "/v1/gas", headers={"PAYMENT-SIGNATURE": make_valid_payment_header()}
            )
        self.assertEqual(status, 402)
        self.assertIn("insufficient_funds", json.loads(raw)["error"])
        receipt = b64decode_json(headers["payment-response"])
        self.assertFalse(receipt["success"])
        self.assertEqual(receipt["errorReason"], "insufficient_funds")

    def test_paid_success_v2_and_legacy_v1_headers(self) -> None:
        fake_gas = {"ethUsd": 3200.0, "cheapestChain": "base", "chains": {}}
        for header_name, version in (("PAYMENT-SIGNATURE", 2), ("X-PAYMENT", 1)):
            stub = StubFacilitator(self.settings)
            app = create_app(self.settings, stub)
            with patch("x402_service.app.get_gas_snapshot", return_value=fake_gas):
                status, headers, raw = asgi_get(
                    app,
                    "/v1/gas",
                    headers={header_name: make_valid_payment_header(version=version)},
                )
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(raw), fake_gas)
            receipt = b64decode_json(headers["payment-response"])
            self.assertTrue(receipt["success"])
            self.assertEqual(receipt["transaction"], "0x" + "cc" * 32)
            self.assertIn("x-payment-response", headers)
            self.assertEqual(len(stub.verify_calls), 1)
            self.assertEqual(len(stub.settle_calls), 1)

    def test_no_charge_on_bad_query_params_or_upstream_error(self) -> None:
        stub = StubFacilitator(self.settings)
        app = create_app(self.settings, stub)

        # Bad address -> 400 without verify or settle
        status, _, _ = asgi_get(
            app,
            "/v1/token-check",
            query_string="address=not-an-address&chain=base",
            headers={"PAYMENT-SIGNATURE": make_valid_payment_header(amount="5000")},
        )
        self.assertEqual(status, 400)
        self.assertEqual(stub.verify_calls, [])
        self.assertEqual(stub.settle_calls, [])

        # Upstream RPC error -> 502 without settle
        with patch("x402_service.app.get_gas_snapshot", side_effect=RpcError("boom")):
            status, _, raw = asgi_get(
                app,
                "/v1/gas",
                headers={"PAYMENT-SIGNATURE": make_valid_payment_header(amount="2000")},
            )
        self.assertEqual(status, 502)
        self.assertFalse(json.loads(raw)["charged"])
        self.assertEqual(len(stub.verify_calls), 1)
        self.assertEqual(stub.settle_calls, [])


class TestAbiAndServicesOffline(unittest.TestCase):
    def test_abi_helpers(self) -> None:
        # Dynamic ABI string "USD Coin"
        raw = "0x" + f"{32:064x}" + f"{8:064x}" + b"USD Coin".hex().ljust(64, "0")
        self.assertEqual(decode_abi_string(raw), "USD Coin")
        # Bytes32 legacy string "MKR"
        b32 = "0x" + b"MKR".hex().ljust(64, "0")
        self.assertEqual(decode_abi_string(b32), "MKR")
        # Uint256 & address
        self.assertEqual(decode_abi_uint256("0x" + f"{6:064x}"), 6)
        self.assertEqual(
            decode_abi_address("0x" + "0" * 24 + "460efd101639f1d69e7b82432f3aa2d177632f2c"),
            DEFAULT_PAY_TO.lower(),
        )
        # Chainlink latestRoundData() word index 1 = $3,125.45 * 1e8
        cl_hex = "0x" + f"{1:064x}" + f"{312545000000:064x}" + "0" * 192
        self.assertEqual(decode_chainlink_price(cl_hex, 8), 3125.45)
        self.assertTrue(encode_balance_of(DEFAULT_PAY_TO).startswith("0x70a08231"))

    def test_gas_snapshot_mocked(self) -> None:
        def fake_rpc(chain, method, params, timeout_s=6.0, rpcs_override=None):
            if method == "eth_gasPrice":
                prices = {"ethereum": hex(15_000_000_000), "base": hex(5_000_000), "arbitrum": hex(10_000_000)}
                return prices[chain.key], "https://mock.rpc", 12.3
            if method == "eth_getBlockByNumber":
                return {"number": hex(123456), "baseFeePerGas": hex(4_000_000)}, "https://mock.rpc", 10.0
            if method == "eth_maxPriorityFeePerGas":
                return hex(1_000_000), "https://mock.rpc", 8.0
            raise AssertionError(method)

        with (
            patch("x402_service.services.fetch_eth_usd_price", return_value=(3000.0, "mock")),
            patch("x402_service.services.rpc_call", side_effect=fake_rpc),
        ):
            out = get_gas_snapshot(Settings())

        self.assertEqual(out["ethUsd"], 3000.0)
        self.assertEqual(out["cheapestChain"], "base")
        self.assertIn("ethereum", out["chains"])
        self.assertIn("arbitrum", out["chains"])
        self.assertGreater(
            out["chains"]["ethereum"]["estimatedCostUsd"]["erc20Transfer"],
            out["chains"]["base"]["estimatedCostUsd"]["erc20Transfer"],
        )

    def test_token_check_mocked_usdc_proxy_and_heuristics(self) -> None:
        impl = "0x" + "aa" * 20
        # Bytecode containing mint(address,uint256), pause(), blacklist(address), eip3009
        impl_code = "0x60806040526340c10f19638456cb5963f9f92be463e3ee160e"

        def fake_rpc(chain, method, params, timeout_s=6.0, rpcs_override=None):
            if method == "eth_getCode":
                target = params[0].lower()
                return (impl_code if target == impl else "0x6080604052"), "https://mock.rpc", 5.0
            if method == "eth_getStorageAt":
                slot = params[1]
                if slot.startswith("0x360894"):
                    return "0x" + "0" * 24 + impl[2:], "https://mock.rpc", 5.0
                return "0x" + "0" * 64, "https://mock.rpc", 5.0
            raise AssertionError(method)

        name_abi = "0x" + f"{32:064x}" + f"{8:064x}" + b"USD Coin".hex().ljust(64, "0")
        sym_abi = "0x" + f"{32:064x}" + f"{4:064x}" + b"USDC".hex().ljust(64, "0")

        def fake_call(chain, to, data, timeout_s=6.0):
            return {
                "0x06fdde03": name_abi,
                "0x95d89b41": sym_abi,
                "0x313ce567": "0x" + f"{6:064x}",
                "0x18160ddd": "0x" + f"{1_000_000_000_000:064x}",
                "0x8da5cb5b": None,
            }.get(data)

        with (
            patch("x402_service.services.rpc_call", side_effect=fake_rpc),
            patch("x402_service.services.safe_eth_call", side_effect=fake_call),
            patch("x402_service.services._check_sourcify", return_value="verified_perfect"),
        ):
            out = check_token(BASE_USDC_ADDRESS, "base", Settings())

        self.assertTrue(out["isContract"])
        self.assertTrue(out["proxy"]["isProxy"])
        self.assertEqual(out["proxy"]["implementation"], impl)
        self.assertEqual(out["metadata"]["symbol"], "USDC")
        self.assertEqual(out["metadata"]["decimals"], 6)
        self.assertEqual(out["metadata"]["totalSupply"], 1_000_000.0)
        self.assertTrue(out["metadata"]["isCanonicalUsdc"])
        self.assertIn("has_mint_selector", out["flags"])
        self.assertIn("has_pause_selector", out["flags"])
        self.assertIn("has_blacklist_selector", out["flags"])
        self.assertTrue(out["capabilities"]["eip3009_transfer_auth"])
        self.assertEqual(out["verdict"], "pass")

    def test_bytecode_heuristics_direct(self) -> None:
        flags, score, caps = _scan_bytecode_heuristics("0x6340c10f1963d505accf")
        self.assertIn("has_mint_selector", flags)
        self.assertTrue(caps["eip2612_permit"])
        self.assertGreater(score, 0)

    def test_wallet_snapshot_mocked(self) -> None:
        def fake_rpc(chain, method, params, timeout_s=6.0, rpcs_override=None):
            if method == "eth_getBalance":
                return (hex(10**17) if chain.key == "base" else "0x0"), "https://mock.rpc", 5.0
            if method == "eth_getTransactionCount":
                return (hex(7) if chain.key == "base" else "0x0"), "https://mock.rpc", 5.0
            if method == "eth_getCode":
                return "0x", "https://mock.rpc", 5.0
            raise AssertionError(method)

        def fake_call(chain, to, data, timeout_s=6.0):
            return "0x" + f"{25_500_000:064x}" if chain.key == "base" else "0x" + "0" * 64

        with (
            patch("x402_service.services.fetch_eth_usd_price", return_value=(3000.0, "mock")),
            patch("x402_service.services.rpc_call", side_effect=fake_rpc),
            patch("x402_service.services.safe_eth_call", side_effect=fake_call),
        ):
            out = get_wallet_snapshot(DEFAULT_PAY_TO, Settings())

        self.assertEqual(out["totals"]["eth"], 0.1)
        self.assertEqual(out["totals"]["usdc"], 25.5)
        self.assertEqual(out["totals"]["usdEstimate"], 325.5)
        self.assertEqual(out["totals"]["activeChains"], ["base"])
        self.assertTrue(out["totals"]["x402Ready"])
        self.assertEqual(out["chains"]["base"]["nonce"], 7)

    def test_bounty_scorer_deterministic_and_ssrf_guard(self) -> None:
        good = score_bounty_content(
            "https://github.com/acme/repo/issues/42",
            (
                "Build webhook integration endpoint. Reward: $500 USDC paid on merge "
                "via on-chain escrow on Base. Acceptance criteria: deliverables include "
                "unit tests and pull request with repro steps."
            ),
            github_issue={"comments": 0, "state": "open", "labels": [{"name": "bounty"}]},
        )
        self.assertEqual(good["rewardDetectedUsd"], 500.0)
        self.assertEqual(good["recommendation"], "pursue")
        self.assertEqual(good["scamRiskFlags"], [])
        self.assertGreaterEqual(good["roiScore"], 60)

        scam = score_bounty_content(
            "https://example.com/scam-bounty",
            "Easy $5000! Deposit required first, send eth to verify and dm me on telegram.",
        )
        self.assertEqual(scam["recommendation"], "skip")
        self.assertIn("upfront_deposit_requested", scam["scamRiskFlags"])
        self.assertIn("off_platform_telegram_dm", scam["scamRiskFlags"])

        # SSRF protections
        for bad_url in (
            "file:///etc/passwd",
            "http://127.0.0.1:8080/health",
            "http://169.254.169.254/latest/meta-data/",
            "http://localhost/secret",
            "http://10.0.0.1/internal",
            "https://user:pass@example.com/",
        ):
            with self.assertRaises(ValueError, msg=f"Should reject {bad_url}"):
                validate_public_http_url(bad_url)


@unittest.skipUnless(os.getenv("RUN_LIVE_TESTS") == "1", "Set RUN_LIVE_TESTS=1 for live RPC checks")
class TestLivePublicRpcSmoke(unittest.TestCase):
    def test_live_gas_token_and_wallet(self) -> None:
        settings = Settings(enable_sourcify=False)
        gas = get_gas_snapshot(settings)
        self.assertGreater(gas["ethUsd"], 100)
        self.assertIn("base", gas["chains"])

        token = check_token(BASE_USDC_ADDRESS, "base", settings)
        self.assertTrue(token["isContract"])
        self.assertEqual(token["metadata"]["symbol"], "USDC")

        wallet = get_wallet_snapshot(DEFAULT_PAY_TO, settings)
        self.assertIn("base", wallet["chains"])
        self.assertGreaterEqual(wallet["totals"]["usdc"], 0)


class TestNewIntelEndpointsOffline(unittest.TestCase):
    def setUp(self) -> None:
        self.settings = Settings(facilitator_url="https://facilitator.test")

    def test_crypto_quote_mocked_and_validation(self) -> None:
        self.assertEqual(parse_crypto_symbols("btc, eth, BTC, sol"), ["BTC", "ETH", "SOL"])
        with self.assertRaises(ValueError):
            parse_crypto_symbols(",".join(f"S{i}" for i in range(11)))
        with self.assertRaises(ValueError):
            parse_crypto_symbols("BAD$SYM")

        def fake_fetch_json(url, **kwargs):
            if "BTC-USD" in url:
                return {"data": {"amount": "50000.5", "currency": "USD"}}
            if "ETH-USD" in url:
                return {"data": {"amount": "3200.25", "currency": "USD"}}
            raise RpcError("not found")

        with patch("x402_service.intel_services._fetch_json", side_effect=fake_fetch_json):
            out = get_crypto_quotes("BTC,ETH,NOPE", self.settings)

        self.assertEqual(out["source"], "coinbase_public_spot")
        self.assertEqual(out["count"], 2)
        self.assertEqual(out["quotes"][0]["priceUsd"], 50000.5)
        self.assertIn("NOPE", out["errors"])

    def test_domain_rdap_parse_and_validation(self) -> None:
        self.assertEqual(normalize_domain("Example.COM."), "example.com")
        for bad in ("", "localhost", "127.0.0.1", "https://example.com", "invalid"):
            with self.assertRaises(ValueError):
                normalize_domain(bad)

        sample = {
            "ldhName": "EXAMPLE.COM",
            "handle": "2336799_DOMAIN_COM-VRSN",
            "status": ["client transfer prohibited"],
            "events": [
                {"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
                {"eventAction": "expiration", "eventDate": "2027-08-13T04:00:00Z"},
            ],
            "nameservers": [{"ldhName": "B.IANA-SERVERS.NET"}, {"ldhName": "A.IANA-SERVERS.NET"}],
            "entities": [
                {
                    "roles": ["registrar"],
                    "publicIds": [{"type": "IANA Registrar ID", "identifier": "376"}],
                    "vcardArray": ["vcard", [["fn", {}, "text", "RESERVED-Internet Assigned Numbers Authority"]]],
                }
            ],
            "secureDNS": {"delegationSigned": True},
            "rdapConformance": ["rdap_level_0"],
        }
        parsed = parse_rdap_response("example.com", sample)
        self.assertEqual(parsed["domain"], "example.com")
        self.assertEqual(parsed["registrar"]["ianaId"], "376")
        self.assertEqual(parsed["nameservers"], ["a.iana-servers.net", "b.iana-servers.net"])
        self.assertTrue(parsed["dnssecSigned"])

        with patch(
            "x402_service.intel_services._safe_fetch_url",
            return_value=(json.dumps(sample), "application/rdap+json", 200),
        ):
            live_mock = get_domain_rdap("example.com", self.settings)
        self.assertEqual(live_mock["dates"]["registration"], "1995-08-14T04:00:00Z")

    def test_hn_digest_mocked(self) -> None:
        def fake_fetch_json(url, **kwargs):
            if url.endswith("topstories.json"):
                return [101, 102]
            if "101.json" in url:
                return {"id": 101, "title": "First", "url": "https://a.example", "score": 99, "by": "alice", "descendants": 12, "time": 1700000000}
            if "102.json" in url:
                return {"id": 102, "title": "Ask HN", "score": 50, "by": "bob", "descendants": 5, "time": 1700000010}
            raise AssertionError(url)

        with patch("x402_service.intel_services._fetch_json", side_effect=fake_fetch_json):
            out = get_hn_digest(2, self.settings)

        self.assertEqual(out["count"], 2)
        self.assertEqual(out["stories"][0]["title"], "First")
        self.assertEqual(out["stories"][1]["url"], "https://news.ycombinator.com/item?id=102")
        with self.assertRaises(ValueError):
            get_hn_digest(50, self.settings)

    def test_clean_html_and_ssrf(self) -> None:
        html = (
            "<html><head><title>Test Page</title>"
            '<meta name="description" content="Short desc">'
            "<style>.x{color:red}</style></head>"
            "<body><!-- secret comment --><nav>Home | About</nav>"
            "<script>alert(1)</script><main><h1>Heading</h1>"
            '<p>Read <a href="https://example.com/docs">docs</a> and <strong>enjoy</strong>.</p>'
            '<ul><li>One</li><li>Two</li></ul><a href="javascript:evil()">skip</a></main>'
            "<footer>Copyright</footer></body></html>"
        )
        out = clean_html_string(html)
        self.assertEqual(out["title"], "Test Page")
        self.assertEqual(out["description"], "Short desc")
        self.assertIn("# Heading", out["markdown"])
        self.assertIn("[docs](https://example.com/docs)", out["markdown"])
        self.assertIn("- One", out["markdown"])
        self.assertNotIn("alert(1)", out["markdown"])
        self.assertNotIn("Copyright", out["markdown"])
        self.assertNotIn("Home | About", out["markdown"])
        self.assertNotIn("secret comment", out["markdown"])
        self.assertNotIn("javascript:", out["markdown"])

        for bad_url in ("http://127.0.0.1/secret", "http://169.254.169.254/latest/meta-data/", "file:///etc/passwd"):
            with self.assertRaises(ValueError):
                validate_html_or_url_body({"url": bad_url})

        stub = StubFacilitator(self.settings)
        app = create_app(self.settings, stub)
        status, _, raw = asgi_post(
            app,
            "/v1/clean-html",
            json_body={"html": html},
            headers={"PAYMENT-SIGNATURE": make_valid_payment_header(amount="2000")},
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["title"], "Test Page")
        self.assertEqual(len(stub.settle_calls), 1)

        # Bad SSRF URL in paid POST returns 400 with ZERO verify/settle
        stub2 = StubFacilitator(self.settings)
        app2 = create_app(self.settings, stub2)
        status2, _, _ = asgi_post(
            app2,
            "/v1/clean-html",
            json_body={"url": "http://169.254.169.254/latest/meta-data/"},
            headers={"PAYMENT-SIGNATURE": make_valid_payment_header(amount="2000")},
        )
        self.assertEqual(status2, 400)
        self.assertEqual(stub2.verify_calls, [])
        self.assertEqual(stub2.settle_calls, [])

    def test_diff_json_deterministic_and_endpoint(self) -> None:
        before = {"a": 1, "b": {"x": True, "k/1": "old"}, "arr": [1, 2, 3], "rm": "bye"}
        after = {"a": 1, "b": {"x": 1, "k/1": "new"}, "arr": [1, 9], "add": 42}
        diff = diff_json_values(before, after)
        self.assertEqual(diff["added"], [{"path": "/add", "value": 42}])
        self.assertEqual(len(diff["removed"]), 2)  # /arr/2 and /rm
        changed_paths = {c["path"] for c in diff["changed"]}
        self.assertEqual(changed_paths, {"/arr/1", "/b/k~11", "/b/x"})  # bool True != int 1, escaped /
        self.assertFalse(diff["summary"]["identical"])

        stub = StubFacilitator(self.settings)
        app = create_app(self.settings, stub)
        status, _, raw = asgi_post(
            app,
            "/v1/diff-json",
            json_body={"before": {"a": 1}, "after": {"a": 2}},
            headers={"PAYMENT-SIGNATURE": make_valid_payment_header(amount="1000")},
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["summary"]["changed"], 1)

    def test_accessibility_audit(self) -> None:
        bad_html = (
            "<html><head></head><body>"
            "<h1>Title</h1><h3>Skipped</h3>"
            '<img src="cat.png">'
            '<input type="text" name="email">'
            '<a href="/x"></a>'
            "<button></button>"
            '<div id="dup">1</div><div id="dup">2</div>'
            "</body></html>"
        )
        res = audit_html_accessibility(bad_html)
        rules = {i["rule"] for i in res["issues"]}
        for expected in ("html-has-lang", "document-title", "img-alt", "heading-order", "label", "link-name", "button-name", "duplicate-id"):
            self.assertIn(expected, rules)
        self.assertLess(res["score"], 50)
        self.assertFalse(res["passed"])

        good_html = (
            '<html lang="en"><head><title>Accessible</title></head><body>'
            "<h1>Main</h1><h2>Sub</h2>"
            '<img src="ok.png" alt="Logo">'
            '<label for="e">Email</label><input id="e" type="email">'
            '<a href="/home">Home</a><button aria-label="Close"></button>'
            "</body></html>"
        )
        good = audit_html_accessibility(good_html)
        self.assertEqual(good["score"], 100)
        self.assertEqual(good["grade"], "A")
        self.assertTrue(good["passed"])

    def test_federal_spending_mocked(self) -> None:
        agencies = {"results": [{"toptier_code": "097", "abbreviation": "DOD", "agency_name": "Department of Defense", "active_fy": "2026", "active_fq": "4", "budget_authority_amount": 100.0, "obligated_amount": 90.0, "outlay_amount": 80.0, "percentage_of_total_budget_authority": 0.16}]}

        def fake_fetch_json(url, *args, **kwargs):
            if "toptier_agencies" in url:
                return agencies
            if "/awards/" in url:
                return {"obligations": 500.0, "transaction_count": 42, "latest_action_date": "2026-09-30"}
            if "/budgetary_resources/" in url:
                return {"agency_data_by_year": [{"fiscal_year": 2026, "agency_budgetary_resources": 1000.0, "agency_total_obligated": 800.0, "agency_total_outlaid": 700.0}]}
            return {"abbreviation": "DOD", "name": "Department of Defense", "mission": "Defense", "website": "https://defense.gov", "subtier_agency_count": 10}

        with (
            patch("x402_service.intel_services._cache_get", return_value=None),
            patch("x402_service.intel_services._cache_set"),
            patch("x402_service.intel_services._fetch_json", side_effect=fake_fetch_json),
        ):
            out = get_federal_spending("DOD", 2026, self.settings)

        self.assertEqual(out["toptierCode"], "097")
        self.assertEqual(out["awards"]["transactionCount"], 42)
        self.assertEqual(out["budgetaryResources"]["totalBudgetaryResources"], 1000.0)

    def test_sec_company_brief_mocked(self) -> None:
        self.assertEqual(normalize_ticker_or_cik("aapl"), "AAPL")
        tickers = {"0": {"cik_str": 320193, "ticker": "AAPL", "title": "Apple Inc."}}
        sub = {
            "name": "Apple Inc.",
            "tickers": ["AAPL"],
            "entityType": "operating",
            "sic": "3571",
            "sicDescription": "Electronic Computers",
            "exchanges": ["Nasdaq"],
            "filings": {
                "recent": {
                    "form": ["10-K"],
                    "filingDate": ["2026-11-01"],
                    "reportDate": ["2026-09-28"],
                    "accessionNumber": ["0000320193-26-000123"],
                    "primaryDocument": ["aapl-20260928.htm"],
                    "primaryDocDescription": ["10-K"],
                }
            },
        }
        with (
            patch("x402_service.intel_services._cache_get", return_value=None),
            patch("x402_service.intel_services._cache_set"),
            patch("x402_service.intel_services._fetch_json", side_effect=[tickers, sub]),
        ):
            out = get_sec_company_brief("AAPL", self.settings)

        self.assertEqual(out["cik"], "0000320193")
        self.assertEqual(out["name"], "Apple Inc.")
        self.assertEqual(out["recentFilings"][0]["form"], "10-K")
        self.assertIn("320193/000032019326000123/aapl-20260928.htm", out["recentFilings"][0]["documentUrl"])

    def test_weather_mocked(self) -> None:
        geo = {"results": [{"name": "London", "country": "United Kingdom", "country_code": "GB", "latitude": 51.5085, "longitude": -0.1257, "timezone": "Europe/London"}]}
        wx = {
            "timezone": "Europe/London",
            "current": {"time": "2026-12-25T00:00", "temperature_2m": 8.5, "apparent_temperature": 6.1, "relative_humidity_2m": 80, "precipitation": 0.0, "wind_speed_10m": 12.0, "wind_direction_10m": 200, "weather_code": 3},
            "daily": {"time": ["2026-12-25"], "temperature_2m_min": [4.0], "temperature_2m_max": [10.0], "precipitation_sum": [0.5], "weather_code": [61]},
        }
        with patch("x402_service.intel_services._fetch_json", side_effect=[geo, wx]):
            out = get_weather("London", None, None, self.settings)
        self.assertEqual(out["location"]["name"], "London")
        self.assertEqual(out["current"]["condition"], "Overcast")
        self.assertEqual(out["daily"][0]["condition"], "Slight rain")

        with self.assertRaises(ValueError):
            get_weather(None, 37.77, None, self.settings)

    def test_x402_inspect_and_security_headers(self) -> None:
        challenge = {
            "x402Version": 2,
            "accepts": [{"scheme": "exact", "network": "eip155:8453", "asset": BASE_USDC_ADDRESS, "payTo": DEFAULT_PAY_TO, "extra": {"name": "USD Coin", "version": "2"}}],
            "extensions": {"bazaar": {"discoverable": True, "info": {"input": {"type": "http"}, "output": {"example": {}}}}},
        }
        b64 = b64encode_json(challenge)
        res = evaluate_x402_response(
            "https://example.com/v1/test",
            402,
            {"payment-required": b64},
            json.dumps(challenge).encode("utf-8"),
            well_known={"services": [{"path": "/v1/test"}]},
        )
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["grade"], "A")
        self.assertTrue(res["bazaarCompliant"])
        self.assertTrue(res["wellKnownFound"])

        sec = evaluate_security_headers(
            "https://example.com",
            200,
            {
                "strict-transport-security": "max-age=31536000",
                "content-security-policy": "default-src 'self'",
                "x-frame-options": "DENY",
                "x-content-type-options": "nosniff",
                "referrer-policy": "strict-origin-when-cross-origin",
                "permissions-policy": "geolocation=()",
            },
            tls_info={"valid": True, "protocol": "TLSv1.3"},
        )
        self.assertEqual(sec["score"], 100)
        self.assertEqual(sec["grade"], "A")

        weak = evaluate_security_headers("http://example.com", 200, {"x-powered-by": "Express"})
        self.assertEqual(weak["score"], 0)
        self.assertEqual(weak["grade"], "F")

        # SSRF blocks
        with self.assertRaises(ValueError):
            inspect_x402_url("http://127.0.0.1:8080/v1/gas", self.settings)
        with self.assertRaises(ValueError):
            audit_security_headers("http://169.254.169.254/latest/meta-data/", self.settings)

    def test_wikipedia_ofac_and_hyperliquid(self) -> None:
        from x402_service.intel_services import (
            _parse_ofac_csv,
            check_ofac_sanctions,
            compute_ta_indicators,
            get_wikipedia_summary,
        )

        wiki_payload = {
            "title": "Ethereum",
            "type": "standard",
            "description": "Decentralized blockchain",
            "extract": "Ethereum is a blockchain.",
            "wikibase_item": "Q16783523",
            "pageid": 41754003,
            "lang": "en",
            "thumbnail": {"source": "https://upload.wikimedia.org/eth.png"},
            "content_urls": {"desktop": {"page": "https://en.wikipedia.org/wiki/Ethereum"}},
        }
        with patch("x402_service.intel_services._fetch_json", return_value=wiki_payload):
            w = get_wikipedia_summary("Ethereum", self.settings)
        self.assertEqual(w["title"], "Ethereum")
        self.assertEqual(w["wikibaseItem"], "Q16783523")

        csv_sample = (
            '36601,"TORNADO CASH","-0-","CYBER2","-0-","-0-","-0-","-0-","-0-","-0-","-0-",'
            '"Digital Currency Address - ETH 0x8589427373D6D84E98730D7795D8f6f8731FDA16;"\n'
        )
        idx = _parse_ofac_csv(csv_sample)
        self.assertEqual(idx["datasetRows"], 1)
        self.assertEqual(idx["indexedCryptoAddresses"], 1)
        with patch("x402_service.intel_services._load_ofac_index", return_value=idx):
            hit = check_ofac_sanctions("0x8589427373D6D84E98730D7795D8f6f8731FDA16", self.settings)
            miss = check_ofac_sanctions("0x460eFd101639f1D69E7B82432F3Aa2D177632f2c", self.settings)
            name_hit = check_ofac_sanctions("tornado cash", self.settings)
        self.assertTrue(hit["sanctioned"])
        self.assertFalse(miss["sanctioned"])
        self.assertTrue(name_hit["sanctioned"])

        candles = [
            {
                "t": i * 3600000,
                "o": str(100 + i),
                "h": str(102 + i),
                "l": str(99 + i),
                "c": str(101 + i),
                "v": "50.0",
            }
            for i in range(60)
        ]
        ta = compute_ta_indicators("BTC", "1h", candles)
        self.assertEqual(ta["signal"], "bullish")
        self.assertEqual(ta["indicators"]["rsi14"], 100.0)
        self.assertIsNotNone(ta["indicators"]["ema50"])
        self.assertIsNotNone(ta["indicators"]["atr14"])

        # OpenAPI contact email check + 402 on all 3 new routes
        app = create_app(self.settings)
        status, _, raw = asgi_get(app, "/openapi.json")
        self.assertEqual(status, 200)
        schema = json.loads(raw)
        self.assertEqual(schema["info"]["contact"]["email"], "acharudatt@gmail.com")
        for path in ("/v1/wikipedia", "/v1/sanctions-check", "/v1/hyperliquid-indicators"):
            st, hdrs, _ = asgi_get(app, path)
            self.assertEqual(st, 402)
            self.assertIn("payment-required", hdrs)

    def test_mcp_streamable_http(self) -> None:
        app = create_app(self.settings)
        st, _, raw = asgi_get(app, "/mcp")
        self.assertEqual(st, 200)
        info = json.loads(raw)
        self.assertEqual(info["transport"], "streamable-http")
        self.assertEqual(info["toolsCount"], 19)

        for req_body, check_fn in [
            ({"jsonrpc": "2.0", "id": 1, "method": "initialize"}, lambda r: self.assertEqual(r["result"]["protocolVersion"], "2024-11-05")),
            ({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, lambda r: self.assertEqual(len(r["result"]["tools"]), 19)),
            ({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_paid_endpoints"}}, lambda r: self.assertFalse(r["result"]["isError"])),
            ({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "gas"}}, lambda r: self.assertTrue(r["result"]["isError"])),
        ]:
            code, _, rbytes = asgi_post(app, "/mcp", req_body)
            self.assertEqual(code, 200)
            check_fn(json.loads(rbytes))


if __name__ == "__main__":
    unittest.main()
