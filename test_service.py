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


def asgi_get(
    app: Any,
    path: str,
    query_string: str = "",
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    """Minimal ASGI 3.0 HTTP GET client for FastAPI testing without httpx."""
    raw_headers = [(b"host", b"api.example.com")]
    for k, v in (headers or {}).items():
        raw_headers.append((k.lower().encode("latin-1"), v.encode("latin-1")))

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "GET",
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
            return {"type": "http.request", "body": b"", "more_body": False}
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
        self.assertEqual(body["paidEndpoints"], 4)

    def test_index_catalog(self) -> None:
        status, _, raw = asgi_get(self.app, "/")
        self.assertEqual(status, 200)
        body = json.loads(raw)
        self.assertEqual(body["payTo"], DEFAULT_PAY_TO)
        paths = {ep["path"] for ep in body["endpoints"]}
        self.assertEqual(
            paths,
            {"/v1/gas", "/v1/token-check", "/v1/wallet-snapshot", "/v1/bounty-score"},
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
            self.assertEqual(len(doc["services"]), 4)
            for svc in doc["services"]:
                self.assertEqual(svc["scheme"], "exact")
                self.assertEqual(svc["network"], BASE_NETWORK_CAIP2)
                self.assertEqual(svc["payTo"], DEFAULT_PAY_TO)
                self.assertTrue(svc["extensions"]["bazaar"]["discoverable"])

    def test_llms_txt(self) -> None:
        status, headers, raw = asgi_get(self.app, "/llms.txt")
        self.assertEqual(status, 200)
        self.assertIn("text/plain", headers["content-type"])
        text = raw.decode("utf-8")
        self.assertIn(DEFAULT_PAY_TO, text)
        self.assertIn(BASE_USDC_ADDRESS, text)
        self.assertIn("/v1/gas", text)
        self.assertIn("/v1/bounty-score", text)

    def test_openapi_enriched(self) -> None:
        status, _, raw = asgi_get(self.app, "/openapi.json")
        self.assertEqual(status, 200)
        schema = json.loads(raw)
        for path, ep in ENDPOINT_CATALOG.items():
            op = schema["paths"][path]["get"]
            self.assertIn("402", op["responses"])
            pay_info = op["x-payment-info"]
            self.assertEqual(pay_info["network"], BASE_NETWORK_CAIP2)
            self.assertEqual(pay_info["payTo"], DEFAULT_PAY_TO)
            self.assertEqual(pay_info["amount"], ep.amount_atomic)
            self.assertIn("x-bazaar", op)


class TestX402ProtocolAndFailClosed(unittest.TestCase):
    def setUp(self) -> None:
        self.settings = Settings(facilitator_url="https://facilitator.test")

    def test_unpaid_requests_return_exact_402_schema(self) -> None:
        stub = StubFacilitator(self.settings)
        app = create_app(self.settings, stub)
        for path, ep in ENDPOINT_CATALOG.items():
            status, headers, raw = asgi_get(app, path)
            self.assertEqual(status, 402, f"Expected 402 for {path}")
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
            self.assertTrue(body["extensions"]["bazaar"]["discoverable"])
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


if __name__ == "__main__":
    unittest.main()
