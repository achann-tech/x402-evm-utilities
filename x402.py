"""x402 v2 (with v1 compatibility) challenge, verification, and settlement helpers."""

from __future__ import annotations

import base64
import binascii
import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any

from .config import (
    BASE_USDC_EIP712_DOMAIN,
    ENDPOINT_CATALOG,
    EndpointPricing,
    Settings,
)

MAX_PAYMENT_HEADER_BYTES = 32 * 1024


def b64encode_json(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return base64.b64encode(raw).decode("ascii")


def b64decode_json(header_value: str) -> dict[str, Any]:
    if not header_value or len(header_value) > MAX_PAYMENT_HEADER_BYTES:
        raise ValueError("Invalid payment header length")
    cleaned = header_value.strip()
    try:
        raw = base64.b64decode(cleaned, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("Payment header is not valid base64") from exc
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError("Decoded payment header is not valid UTF-8 JSON") from exc
    if not isinstance(data, dict):
        raise ValueError("Decoded payment payload must be a JSON object")
    return data


def extract_payment_header(headers: dict[str, str] | Any) -> tuple[str | None, str]:
    """Return (header_value, protocol_header_variant). Supports v2 and legacy v1."""
    # Starlette Headers is case-insensitive
    v2 = headers.get("payment-signature")
    if v2:
        return v2, "v2"
    v1 = headers.get("x-payment")
    if v1:
        return v1, "v1"
    return None, "none"


def build_bazaar_extension(endpoint: EndpointPricing) -> dict[str, Any]:
    """Build x402 v2 Bazaar discovery extension matching CDP Bazaar & JSON Schema Draft 2020-12."""
    query_props: dict[str, Any] = {}
    required_params: list[str] = []
    query_example: dict[str, Any] = {}

    for name, meta in endpoint.query_params.items():
        query_props[name] = {
            "type": meta.get("type", "string"),
            "description": meta.get("description", ""),
        }
        if meta.get("required"):
            required_params.append(name)
        if "example" in meta:
            query_example[name] = meta["example"]

    body_props: dict[str, Any] = {}
    required_body: list[str] = []
    body_example: dict[str, Any] = {}

    for name, meta in endpoint.body_params.items():
        body_props[name] = {
            "type": meta.get("type", "string"),
            "description": meta.get("description", ""),
        }
        if meta.get("required"):
            required_body.append(name)
        if "example" in meta:
            body_example[name] = meta["example"]

    input_info: dict[str, Any] = {
        "type": "http",
        "method": endpoint.method,
    }
    if query_example:
        input_info["queryParams"] = query_example
    if endpoint.method.upper() == "POST" or body_props:
        input_info["bodyType"] = "json"
        if body_example:
            input_info["body"] = body_example

    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "type": {"type": "string", "const": "http"},
            "method": {"type": "string", "enum": [endpoint.method]},
        },
        "required": ["type", "method"],
    }
    if query_props:
        qp_schema: dict[str, Any] = {"type": "object", "properties": query_props}
        if required_params:
            qp_schema["required"] = required_params
        input_schema["properties"]["queryParams"] = qp_schema
    if body_props:
        input_schema["properties"]["bodyType"] = {"type": "string", "const": "json"}
        b_schema: dict[str, Any] = {"type": "object", "properties": body_props}
        if required_body:
            b_schema["required"] = required_body
        input_schema["properties"]["body"] = b_schema

    return {
        "discoverable": True,
        "info": {
            "input": input_info,
            "output": {
                "type": "json",
                "example": endpoint.output_example,
            },
        },
        "schema": {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "properties": {
                "input": input_schema,
                "output": {
                    "type": "object",
                    "properties": {
                        "type": {"type": "string"},
                        "example": {"type": "object"},
                    },
                },
            },
            "required": ["input"],
        },
    }


def build_payment_requirement(
    settings: Settings,
    endpoint: EndpointPricing,
    include_legacy_max: bool = False,
) -> dict[str, Any]:
    """Build exact-scheme PaymentRequirements object for Base mainnet USDC."""
    req: dict[str, Any] = {
        "scheme": "exact",
        "network": settings.network,
        "amount": endpoint.amount_atomic,
        "asset": settings.asset,
        "payTo": settings.pay_to,
        "maxTimeoutSeconds": settings.max_timeout_seconds,
        "extra": dict(BASE_USDC_EIP712_DOMAIN),
    }
    if include_legacy_max:
        # Helps v1 clients and x402scan checkers while keeping facilitator payload clean
        req["maxAmountRequired"] = endpoint.amount_atomic
    return req


def build_payment_required_response(
    settings: Settings,
    endpoint: EndpointPricing,
    resource_url: str,
    error_message: str = "PAYMENT-SIGNATURE header is required",
) -> dict[str, Any]:
    """Build x402 v2 PaymentRequired JSON envelope (also compatible with v1 body readers)."""
    return {
        "x402Version": 2,
        "error": error_message,
        "resource": {
            "url": resource_url,
            "description": endpoint.description,
            "mimeType": "application/json",
        },
        "accepts": [
            build_payment_requirement(settings, endpoint, include_legacy_max=True)
        ],
        "extensions": {
            "bazaar": build_bazaar_extension(endpoint),
        },
    }


def validate_payment_payload_structure(
    payload: dict[str, Any],
    settings: Settings,
    endpoint: EndpointPricing,
) -> tuple[bool, str | None]:
    """Local fail-fast sanity validation before invoking the remote facilitator."""
    version = payload.get("x402Version")
    if version not in (1, 2):
        return False, "unsupported_x402_version"

    if version == 2:
        accepted = payload.get("accepted")
        if not isinstance(accepted, dict):
            return False, "missing_accepted_requirement"
        scheme = accepted.get("scheme")
        network = accepted.get("network")
    else:
        scheme = payload.get("scheme")
        network = payload.get("network")

    if scheme != "exact":
        return False, "unsupported_scheme"
    if network != settings.network:
        return False, "invalid_network"

    inner = payload.get("payload")
    if not isinstance(inner, dict):
        return False, "missing_payment_payload"

    # If EIP-3009 authorization fields are present, enforce recipient, amount, and expiry
    auth = inner.get("authorization")
    if isinstance(auth, dict):
        to_addr = str(auth.get("to", "")).lower()
        if to_addr and to_addr != settings.pay_to.lower():
            return False, "invalid_exact_evm_recipient"
        if "value" in auth:
            try:
                auth_value = int(str(auth["value"]))
            except ValueError:
                return False, "invalid_exact_evm_authorization_value"
            if auth_value < int(endpoint.amount_atomic):
                return False, "insufficient_authorization_amount"
        if "validBefore" in auth:
            try:
                valid_before = int(str(auth["validBefore"]))
            except ValueError:
                return False, "invalid_authorization_expiry"
            if valid_before <= int(time.time()):
                return False, "authorization_expired"

    return True, None


@dataclass(frozen=True)
class VerifyResult:
    is_valid: bool
    payer: str | None = None
    invalid_reason: str | None = None
    raw: dict[str, Any] | None = None


@dataclass(frozen=True)
class SettleResult:
    success: bool
    transaction: str | None = None
    network: str | None = None
    payer: str | None = None
    error_reason: str | None = None
    raw: dict[str, Any] | None = None


class FacilitatorClient:
    """HTTP client for x402 facilitator /verify and /settle endpoints (fail-closed)."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    def _post(self, action: str, body: dict[str, Any]) -> dict[str, Any]:
        url = f"{self.settings.facilitator_url}/{action.lstrip('/')}"
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "x402-intel-service/1.0",
        }
        if self.settings.facilitator_auth_token:
            headers["Authorization"] = f"Bearer {self.settings.facilitator_auth_token}"

        req = urllib.request.Request(
            url,
            data=json.dumps(body).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(
            req, timeout=self.settings.facilitator_timeout_s
        ) as resp:
            raw = resp.read(256 * 1024)
        parsed = json.loads(raw.decode("utf-8"))
        if not isinstance(parsed, dict):
            raise ValueError(f"Facilitator {action} returned non-object JSON")
        return parsed

    def verify(
        self,
        payment_payload: dict[str, Any],
        endpoint: EndpointPricing,
        resource_url: str,
    ) -> VerifyResult:
        """Verify payment authorization via facilitator /verify. Always fails closed."""
        payment_requirements = build_payment_requirement(
            self.settings, endpoint, include_legacy_max=False
        )
        enriched_payload = dict(payment_payload)
        enriched_payload.setdefault(
            "resource",
            {
                "url": resource_url,
                "description": endpoint.description,
                "mimeType": "application/json",
            },
        )
        req_body = {
            "x402Version": payment_payload.get("x402Version", 2),
            "paymentPayload": enriched_payload,
            "paymentRequirements": payment_requirements,
        }
        try:
            data = self._post("verify", req_body)
        except urllib.error.HTTPError as exc:
            return VerifyResult(
                is_valid=False,
                invalid_reason=f"facilitator_verify_http_{exc.code}",
            )
        except Exception as exc:
            return VerifyResult(
                is_valid=False,
                invalid_reason=f"facilitator_verify_unavailable:{type(exc).__name__}",
            )

        is_valid = bool(data.get("isValid") is True)
        return VerifyResult(
            is_valid=is_valid,
            payer=data.get("payer") if isinstance(data.get("payer"), str) else None,
            invalid_reason=(
                None
                if is_valid
                else str(data.get("invalidReason") or "verification_failed")
            ),
            raw=data,
        )

    def settle(
        self,
        payment_payload: dict[str, Any],
        endpoint: EndpointPricing,
        resource_url: str,
    ) -> SettleResult:
        """Settle verified payment via facilitator /settle. Always fails closed."""
        payment_requirements = build_payment_requirement(
            self.settings, endpoint, include_legacy_max=False
        )
        enriched_payload = dict(payment_payload)
        enriched_payload.setdefault(
            "resource",
            {
                "url": resource_url,
                "description": endpoint.description,
                "mimeType": "application/json",
            },
        )
        extensions = dict(enriched_payload.get("extensions") or {})
        extensions.setdefault("bazaar", build_bazaar_extension(endpoint))
        enriched_payload["extensions"] = extensions

        req_body = {
            "x402Version": payment_payload.get("x402Version", 2),
            "paymentPayload": enriched_payload,
            "paymentRequirements": payment_requirements,
        }
        try:
            data = self._post("settle", req_body)
        except urllib.error.HTTPError as exc:
            return SettleResult(
                success=False,
                network=self.settings.network,
                error_reason=f"facilitator_settle_http_{exc.code}",
            )
        except Exception as exc:
            return SettleResult(
                success=False,
                network=self.settings.network,
                error_reason=f"facilitator_settle_unavailable:{type(exc).__name__}",
            )

        success = bool(data.get("success") is True)
        return SettleResult(
            success=success,
            transaction=(
                data.get("transaction")
                if isinstance(data.get("transaction"), str)
                else None
            ),
            network=str(data.get("network") or self.settings.network),
            payer=data.get("payer") if isinstance(data.get("payer"), str) else None,
            error_reason=(
                None if success else str(data.get("errorReason") or "settlement_failed")
            ),
            raw=data,
        )


def settlement_response_dict(settle_result: SettleResult) -> dict[str, Any]:
    out: dict[str, Any] = {
        "success": settle_result.success,
        "network": settle_result.network,
    }
    if settle_result.transaction:
        out["transaction"] = settle_result.transaction
    if settle_result.payer:
        out["payer"] = settle_result.payer
    if settle_result.error_reason:
        out["errorReason"] = settle_result.error_reason
    return out


def build_well_known_manifest(settings: Settings, base_url: str) -> dict[str, Any]:
    """Build /.well-known/x402.json manifest compatible with x402scan, CDP Bazaar & AgentGrade."""
    services = []
    for ep in ENDPOINT_CATALOG.values():
        svc: dict[str, Any] = {
            "method": ep.method,
            "path": ep.path,
            "url": f"{base_url}{ep.path}",
            "summary": ep.summary,
            "description": ep.description,
            "scheme": "exact",
            "network": settings.network,
            "asset": settings.asset,
            "amount": ep.amount_atomic,
            "maxAmountRequired": ep.amount_atomic,
            "priceUsd": ep.price_usd,
            "payTo": settings.pay_to,
            "queryParams": ep.query_params,
            "extensions": {
                "bazaar": build_bazaar_extension(ep),
            },
        }
        if ep.body_params:
            svc["bodyParams"] = ep.body_params
        services.append(svc)
    return {
        "x402Version": 2,
        "provider": settings.service_name,
        "name": settings.service_name,
        "version": settings.service_version,
        "description": (
            "Zero-API-key live EVM intelligence, crypto/Hyperliquid TA, SEC/USASpending/OFAC SDN data, "
            "Wikipedia, RDAP, weather, HN digest, HTML/JSON/WCAG utilities, and x402/security auditors "
            "for AI agents. Pay per call in USDC on Base via x402."
        ),
        "contact": {"email": "acharudatt@gmail.com"},
        "network": settings.network,
        "asset": settings.asset,
        "payTo": settings.pay_to,
        "facilitator": settings.facilitator_url,
        "documentation": f"{base_url}/llms.txt",
        "openapi": f"{base_url}/openapi.json",
        "services": services,
    }


def build_llms_txt(settings: Settings, base_url: str) -> str:
    """Build plain-text /llms.txt catalog for LLM agents."""
    lines = [
        f"# {settings.service_name}",
        "",
        "Zero-API-key, pay-per-request live data, on-chain EVM intelligence, and developer utility API for AI agents.",
        "Payments use the x402 HTTP 402 protocol in canonical USDC on Base mainnet.",
        "",
        f"- Base URL: {base_url}",
        f"- Protocol: x402 v2 (v1 X-PAYMENT compatible)",
        f"- Scheme: exact",
        f"- Network: {settings.network} (Base mainnet)",
        f"- Asset: {settings.asset} (USDC, 6 decimals)",
        f"- Pay To: {settings.pay_to}",
        f"- Facilitator: {settings.facilitator_url}",
        f"- Discovery JSON: {base_url}/.well-known/x402.json",
        f"- OpenAPI Schema: {base_url}/openapi.json",
        "",
        "## Paid Endpoints",
        "",
    ]
    for ep in ENDPOINT_CATALOG.values():
        qp_str = (
            "?" + "&".join(f"{k}=<{v.get('type', 'str')}>" for k, v in ep.query_params.items())
            if ep.query_params
            else ""
        )
        body_hint = ""
        if ep.body_params:
            keys = ", ".join(ep.body_params.keys())
            body_hint = f" [JSON body: {keys}]"
        lines.append(
            f"- `{ep.method} {ep.path}{qp_str}`{body_hint} — **${ep.price_usd} USDC** "
            f"({ep.amount_atomic} atomic units): {ep.summary}"
        )
        lines.append(f"  {ep.description}")
    lines.extend(
        [
            "",
            "## How To Pay",
            "",
            "1. Call any `/v1/*` endpoint without a payment header.",
            "2. Receive HTTP `402 Payment Required` with base64 JSON `PAYMENT-REQUIRED` header (and identical JSON body).",
            "3. Sign an EIP-3009 `transferWithAuthorization` for Base USDC (`USD Coin`, version `2`).",
            "4. Retry the same request with `PAYMENT-SIGNATURE: <base64>` (or legacy `X-PAYMENT: <base64>`).",
            "5. On success, receive HTTP `200 OK` with live JSON data and `PAYMENT-RESPONSE` settlement receipt.",
            "   Failed/invalid requests are never settled.",
            "",
            "## Free Endpoints",
            "",
            "- `GET /health` — Service health and payment configuration",
            "- `GET /` — JSON catalog and quickstart",
            "- `GET /.well-known/x402.json` — Machine-readable x402 discovery document",
            "- `GET /llms.txt` — This plain-text guide",
            "- `GET /openapi.json` — OpenAPI 3.1 schema with x-payment-info metadata",
            "",
        ]
    )
    return "\n".join(lines)
