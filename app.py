"""FastAPI x402-gated API microservice paying USDC on Base mainnet."""

from __future__ import annotations

import os
from collections.abc import Callable
from typing import Any

from fastapi import FastAPI, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.openapi.utils import get_openapi
from fastapi.responses import JSONResponse, PlainTextResponse

from .config import ENDPOINT_CATALOG, EndpointPricing, Settings
from .rpc import RpcError, is_valid_address
from .services import (
    check_token,
    get_gas_snapshot,
    get_wallet_snapshot,
    score_bounty_url,
    validate_public_http_url,
)
from .x402 import (
    FacilitatorClient,
    b64decode_json,
    b64encode_json,
    build_bazaar_extension,
    build_llms_txt,
    build_payment_required_response,
    build_well_known_manifest,
    extract_payment_header,
    settlement_response_dict,
    validate_payment_payload_structure,
)


def _resolve_base_url(request: Request, settings: Settings) -> str:
    if settings.public_base_url:
        return settings.public_base_url
    proto = request.headers.get("x-forwarded-proto") or request.url.scheme
    host = request.headers.get("x-forwarded-host") or request.headers.get("host") or request.url.netloc
    return f"{proto}://{host}".rstrip("/")


def _payment_required_json_response(
    settings: Settings,
    endpoint: EndpointPricing,
    resource_url: str,
    error_message: str,
    extra_headers: dict[str, str] | None = None,
) -> JSONResponse:
    challenge = build_payment_required_response(
        settings=settings,
        endpoint=endpoint,
        resource_url=resource_url,
        error_message=error_message,
    )
    headers = {
        "PAYMENT-REQUIRED": b64encode_json(challenge),
        "Cache-Control": "no-store",
    }
    if extra_headers:
        headers.update(extra_headers)
    return JSONResponse(status_code=402, content=challenge, headers=headers)


def create_app(
    settings: Settings | None = None,
    facilitator_client: FacilitatorClient | None = None,
) -> FastAPI:
    cfg = settings or Settings()
    facilitator = facilitator_client or FacilitatorClient(cfg)

    app = FastAPI(
        title=cfg.service_name,
        version=cfg.service_version,
        description=(
            "Zero-API-key, pay-per-request on-chain EVM intelligence and bounty scoring API "
            "gated by the x402 HTTP 402 protocol (USDC on Base mainnet)."
        ),
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=False,
        allow_methods=["GET", "OPTIONS"],
        allow_headers=[
            "Content-Type",
            "PAYMENT-SIGNATURE",
            "X-PAYMENT",
            "Access-Control-Expose-Headers",
        ],
        expose_headers=[
            "PAYMENT-REQUIRED",
            "PAYMENT-RESPONSE",
            "X-PAYMENT-RESPONSE",
        ],
    )

    def _gate_and_run(
        request: Request,
        endpoint: EndpointPricing,
        validator: Callable[[], None] | None,
        handler: Callable[[], dict[str, Any]],
    ) -> JSONResponse:
        base_url = _resolve_base_url(request, cfg)
        resource_url = f"{base_url}{endpoint.path}"

        raw_header, header_variant = extract_payment_header(request.headers)
        if not raw_header:
            return _payment_required_json_response(
                cfg,
                endpoint,
                resource_url,
                "PAYMENT-SIGNATURE header is required",
            )

        try:
            payment_payload = b64decode_json(raw_header)
        except ValueError as exc:
            return _payment_required_json_response(
                cfg,
                endpoint,
                resource_url,
                f"Invalid payment header: {exc}",
            )

        struct_ok, struct_err = validate_payment_payload_structure(
            payment_payload, cfg, endpoint
        )
        if not struct_ok:
            return _payment_required_json_response(
                cfg,
                endpoint,
                resource_url,
                f"Payment rejected: {struct_err}",
            )

        # Validate caller parameters before verify/settle so agents are never charged for 400s
        if validator is not None:
            try:
                validator()
            except ValueError as exc:
                return JSONResponse(
                    status_code=400,
                    content={"error": "invalid_request", "detail": str(exc)},
                )

        # 1) Fail-closed verification via facilitator /verify
        verify_res = facilitator.verify(payment_payload, endpoint, resource_url)
        if not verify_res.is_valid:
            return _payment_required_json_response(
                cfg,
                endpoint,
                resource_url,
                f"Payment verification failed: {verify_res.invalid_reason}",
            )

        # 2) Execute data handler (never settle on upstream failure)
        try:
            data = handler()
        except ValueError as exc:
            return JSONResponse(
                status_code=400,
                content={"error": "invalid_request", "detail": str(exc)},
            )
        except RpcError as exc:
            return JSONResponse(
                status_code=502,
                content={
                    "error": "upstream_error",
                    "detail": str(exc),
                    "charged": False,
                },
            )
        except Exception as exc:
            return JSONResponse(
                status_code=500,
                content={
                    "error": "internal_error",
                    "detail": f"Unexpected error: {type(exc).__name__}",
                    "charged": False,
                },
            )

        # 3) Settle payment on-chain via facilitator /settle (fail closed by default)
        settle_res = facilitator.settle(payment_payload, endpoint, resource_url)
        receipt = settlement_response_dict(settle_res)
        receipt_b64 = b64encode_json(receipt)
        receipt_headers = {
            "PAYMENT-RESPONSE": receipt_b64,
            "X-PAYMENT-RESPONSE": receipt_b64,
        }

        if cfg.require_settle and not settle_res.success:
            return _payment_required_json_response(
                cfg,
                endpoint,
                resource_url,
                f"Payment settlement failed: {settle_res.error_reason}",
                extra_headers=receipt_headers,
            )

        return JSONResponse(
            status_code=200,
            content=data,
            headers={
                **receipt_headers,
                "X-X402-Header-Variant": header_variant,
                "Cache-Control": "no-store",
            },
        )

    # ---- Free discovery endpoints ----

    @app.get("/health", tags=["discovery"])
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": cfg.service_name,
            "version": cfg.service_version,
            "x402Version": 2,
            "network": cfg.network,
            "asset": cfg.asset,
            "payTo": cfg.pay_to,
            "facilitator": cfg.facilitator_url,
            "requireSettle": cfg.require_settle,
            "paidEndpoints": len(ENDPOINT_CATALOG),
        }

    @app.get("/", tags=["discovery"])
    def index(request: Request) -> dict[str, Any]:
        base_url = _resolve_base_url(request, cfg)
        return {
            "service": cfg.service_name,
            "version": cfg.service_version,
            "protocol": "x402",
            "x402Version": 2,
            "network": cfg.network,
            "asset": cfg.asset,
            "payTo": cfg.pay_to,
            "facilitator": cfg.facilitator_url,
            "discovery": {
                "wellKnown": f"{base_url}/.well-known/x402.json",
                "llmsTxt": f"{base_url}/llms.txt",
                "openapi": f"{base_url}/openapi.json",
                "health": f"{base_url}/health",
            },
            "endpoints": [
                {
                    "method": ep.method,
                    "path": ep.path,
                    "priceUsd": ep.price_usd,
                    "amountAtomicUsdc": ep.amount_atomic,
                    "summary": ep.summary,
                    "queryParams": ep.query_params,
                }
                for ep in ENDPOINT_CATALOG.values()
            ],
            "quickstart": {
                "probe402": f"curl -i {base_url}/v1/gas",
                "decodeChallenge": (
                    f"curl -sD - -o /dev/null {base_url}/v1/gas | "
                    "grep -i '^payment-required:' | cut -d' ' -f2- | tr -d '\\r' | base64 -d"
                ),
            },
        }

    @app.get("/.well-known/x402.json", tags=["discovery"])
    @app.get("/.well-known/x402", tags=["discovery"], include_in_schema=False)
    def well_known_x402(request: Request) -> dict[str, Any]:
        base_url = _resolve_base_url(request, cfg)
        return build_well_known_manifest(cfg, base_url)

    @app.get("/llms.txt", response_class=PlainTextResponse, tags=["discovery"])
    def llms_txt(request: Request) -> PlainTextResponse:
        base_url = _resolve_base_url(request, cfg)
        return PlainTextResponse(content=build_llms_txt(cfg, base_url))

    # ---- Paid x402-gated live-data endpoints ----

    @app.get("/v1/gas", tags=["paid"])
    def v1_gas(request: Request) -> JSONResponse:
        endpoint = ENDPOINT_CATALOG["/v1/gas"]
        return _gate_and_run(
            request=request,
            endpoint=endpoint,
            validator=None,
            handler=lambda: get_gas_snapshot(cfg),
        )

    @app.get("/v1/token-check", tags=["paid"])
    def v1_token_check(
        request: Request,
        address: str | None = Query(default=None, description="0x ERC-20 contract address"),
        chain: str = Query(default="base", description="base, ethereum, or arbitrum"),
    ) -> JSONResponse:
        endpoint = ENDPOINT_CATALOG["/v1/token-check"]

        def _validate() -> None:
            if not address or not is_valid_address(address):
                raise ValueError("Query param 'address' must be a valid 0x 20-byte EVM address")
            if chain.lower() not in ("base", "ethereum", "arbitrum"):
                raise ValueError("Query param 'chain' must be one of: base, ethereum, arbitrum")

        return _gate_and_run(
            request=request,
            endpoint=endpoint,
            validator=_validate,
            handler=lambda: check_token(address or "", chain, cfg),
        )

    @app.get("/v1/wallet-snapshot", tags=["paid"])
    def v1_wallet_snapshot(
        request: Request,
        address: str | None = Query(default=None, description="0x EVM wallet address"),
    ) -> JSONResponse:
        endpoint = ENDPOINT_CATALOG["/v1/wallet-snapshot"]

        def _validate() -> None:
            if not address or not is_valid_address(address):
                raise ValueError("Query param 'address' must be a valid 0x 20-byte EVM address")

        return _gate_and_run(
            request=request,
            endpoint=endpoint,
            validator=_validate,
            handler=lambda: get_wallet_snapshot(address or "", cfg),
        )

    @app.get("/v1/bounty-score", tags=["paid"])
    def v1_bounty_score(
        request: Request,
        url: str | None = Query(default=None, description="Public http/https bounty URL"),
    ) -> JSONResponse:
        endpoint = ENDPOINT_CATALOG["/v1/bounty-score"]

        def _validate() -> None:
            if not url:
                raise ValueError("Query param 'url' is required")
            validate_public_http_url(url)

        return _gate_and_run(
            request=request,
            endpoint=endpoint,
            validator=_validate,
            handler=lambda: score_bounty_url(url or "", cfg),
        )

    # ---- OpenAPI enriched with x-payment-info & Bazaar metadata ----

    def custom_openapi() -> dict[str, Any]:
        if app.openapi_schema:
            return app.openapi_schema
        schema = get_openapi(
            title=cfg.service_name,
            version=cfg.service_version,
            description=app.description,
            routes=app.routes,
        )
        schema.setdefault("info", {})["x-guidance"] = (
            "Zero-API-key, live on-chain EVM intelligence paid per request in USDC on Base (eip155:8453). "
            "Endpoints: GET /v1/gas ($0.002) for multi-chain gas & USD fee estimates, "
            "GET /v1/wallet-snapshot?address=0x... ($0.003) for ETH+USDC balances & nonce across Ethereum/Base/Arbitrum, "
            "GET /v1/token-check?address=0x...&chain=base ($0.005) for ERC-20 proxy/mint/pause/blacklist/Sourcify preflight, "
            "and GET /v1/bounty-score?url=https://... ($0.005) for deterministic bounty ROI/risk scoring. "
            "Send an unpaid request first to receive the HTTP 402 PAYMENT-REQUIRED challenge."
        )
        for path, ep in ENDPOINT_CATALOG.items():
            op = schema.get("paths", {}).get(path, {}).get(ep.method.lower())
            if isinstance(op, dict):
                op["x-payment-info"] = {
                    "price": {
                        "mode": "fixed",
                        "currency": "USD",
                        "amount": f"{float(ep.price_usd):.6f}",
                    },
                    "protocols": [{"x402": {}}],
                    "x402Version": 2,
                    "scheme": "exact",
                    "network": cfg.network,
                    "asset": cfg.asset,
                    "payTo": cfg.pay_to,
                    "amount": ep.amount_atomic,
                    "priceUsd": ep.price_usd,
                    "pricingMode": "fixed",
                }
                op["x-bazaar"] = build_bazaar_extension(ep)
                responses = op.setdefault("responses", {})
                responses["402"] = {
                    "description": f"Payment Required (${ep.price_usd} USDC on Base via x402)"
                }
        app.openapi_schema = schema
        return schema

    app.openapi = custom_openapi  # type: ignore[method-assign]
    return app


app = create_app()

if __name__ == "__main__":
    import uvicorn

    port = int(os.getenv("PORT", "8080"))
    uvicorn.run("x402_service.app:app", host="0.0.0.0", port=port, reload=False)
