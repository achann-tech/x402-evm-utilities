"""FastAPI x402-gated API microservice paying USDC on Base mainnet."""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from typing import Any

from fastapi import FastAPI, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.openapi.utils import get_openapi
from fastapi.responses import JSONResponse, PlainTextResponse

from .config import ENDPOINT_CATALOG, EndpointPricing, Settings
from .intel_services import (
    accessibility_audit_request,
    audit_security_headers,
    check_ofac_sanctions,
    clean_html_request,
    diff_json_values,
    get_crypto_quotes,
    get_domain_rdap,
    get_federal_spending,
    get_hn_digest,
    get_hyperliquid_indicators,
    get_sec_company_brief,
    get_weather,
    get_wikipedia_summary,
    inspect_x402_url,
    normalize_domain,
    normalize_ticker_or_cik,
    normalize_wiki_topic,
    parse_crypto_symbols,
    validate_diff_json_body,
    validate_fiscal_year,
    validate_hn_limit,
    validate_html_or_url_body,
    validate_hyperliquid_params,
    validate_sanctions_query,
    validate_weather_params,
)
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

MAX_REQUEST_BODY_BYTES = 1024 * 1024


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


async def _read_json_body(request: Request) -> Any:
    raw = await request.body()
    if len(raw) > MAX_REQUEST_BODY_BYTES:
        raise ValueError(f"Request body exceeds {MAX_REQUEST_BODY_BYTES} byte limit")
    if not raw or not raw.strip():
        raise ValueError("JSON request body is required")
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError(f"Invalid JSON request body: {exc}") from exc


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
            "Zero-API-key, pay-per-request live data, on-chain EVM intelligence, and developer utility API "
            "gated by the x402 HTTP 402 protocol (USDC on Base mainnet)."
        ),
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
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
                    **({"bodyParams": ep.body_params} if ep.body_params else {}),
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

    @app.get("/v1/crypto-quote", tags=["paid"])
    def v1_crypto_quote(
        request: Request,
        symbols: str | None = Query(default="BTC,ETH,SOL", description="Comma-separated ticker symbols (max 10)"),
    ) -> JSONResponse:
        endpoint = ENDPOINT_CATALOG["/v1/crypto-quote"]

        def _validate() -> None:
            parse_crypto_symbols(symbols)

        return _gate_and_run(
            request=request,
            endpoint=endpoint,
            validator=_validate,
            handler=lambda: get_crypto_quotes(symbols, cfg),
        )

    @app.get("/v1/domain-rdap", tags=["paid"])
    def v1_domain_rdap(
        request: Request,
        domain: str | None = Query(default=None, description="Domain name (e.g. example.com)"),
    ) -> JSONResponse:
        endpoint = ENDPOINT_CATALOG["/v1/domain-rdap"]

        def _validate() -> None:
            normalize_domain(domain)

        return _gate_and_run(
            request=request,
            endpoint=endpoint,
            validator=_validate,
            handler=lambda: get_domain_rdap(domain, cfg),
        )

    @app.get("/v1/hn-digest", tags=["paid"])
    def v1_hn_digest(
        request: Request,
        limit: int = Query(default=15, description="Number of top stories (1-30)"),
    ) -> JSONResponse:
        endpoint = ENDPOINT_CATALOG["/v1/hn-digest"]

        def _validate() -> None:
            validate_hn_limit(limit)

        return _gate_and_run(
            request=request,
            endpoint=endpoint,
            validator=_validate,
            handler=lambda: get_hn_digest(limit, cfg),
        )

    @app.post("/v1/clean-html", tags=["paid"])
    async def v1_clean_html(request: Request) -> JSONResponse:
        endpoint = ENDPOINT_CATALOG["/v1/clean-html"]
        raw_header, _ = extract_payment_header(request.headers)
        if not raw_header:
            return _gate_and_run(request, endpoint, None, lambda: {})
        try:
            body = await _read_json_body(request)
        except ValueError as exc:
            return JSONResponse(status_code=400, content={"error": "invalid_request", "detail": str(exc)})
        return _gate_and_run(
            request=request,
            endpoint=endpoint,
            validator=lambda: validate_html_or_url_body(body),
            handler=lambda: clean_html_request(body, cfg),
        )

    @app.post("/v1/diff-json", tags=["paid"])
    async def v1_diff_json(request: Request) -> JSONResponse:
        endpoint = ENDPOINT_CATALOG["/v1/diff-json"]
        raw_header, _ = extract_payment_header(request.headers)
        if not raw_header:
            return _gate_and_run(request, endpoint, None, lambda: {})
        try:
            body = await _read_json_body(request)
        except ValueError as exc:
            return JSONResponse(status_code=400, content={"error": "invalid_request", "detail": str(exc)})
        return _gate_and_run(
            request=request,
            endpoint=endpoint,
            validator=lambda: validate_diff_json_body(body),
            handler=lambda: diff_json_values(body["before"], body["after"]),
        )

    @app.post("/v1/accessibility-audit", tags=["paid"])
    async def v1_accessibility_audit(request: Request) -> JSONResponse:
        endpoint = ENDPOINT_CATALOG["/v1/accessibility-audit"]
        raw_header, _ = extract_payment_header(request.headers)
        if not raw_header:
            return _gate_and_run(request, endpoint, None, lambda: {})
        try:
            body = await _read_json_body(request)
        except ValueError as exc:
            return JSONResponse(status_code=400, content={"error": "invalid_request", "detail": str(exc)})
        return _gate_and_run(
            request=request,
            endpoint=endpoint,
            validator=lambda: validate_html_or_url_body(body),
            handler=lambda: accessibility_audit_request(body, cfg),
        )

    @app.get("/v1/federal-spending", tags=["paid"])
    def v1_federal_spending(
        request: Request,
        agency: str | None = Query(default="DOD", description="Agency abbreviation or toptier code (e.g. DOD, HHS, NASA)"),
        fiscal_year: int = Query(default=2026, description="Federal fiscal year (2017-2030)"),
    ) -> JSONResponse:
        endpoint = ENDPOINT_CATALOG["/v1/federal-spending"]

        def _validate() -> None:
            validate_fiscal_year(fiscal_year)
            if agency is not None and not agency.strip():
                raise ValueError("Query param 'agency' cannot be empty")

        return _gate_and_run(
            request=request,
            endpoint=endpoint,
            validator=_validate,
            handler=lambda: get_federal_spending(agency, fiscal_year, cfg),
        )

    @app.get("/v1/sec-company-brief", tags=["paid"])
    def v1_sec_company_brief(
        request: Request,
        ticker: str | None = Query(default=None, description="Stock ticker symbol (e.g. AAPL) or numeric CIK"),
    ) -> JSONResponse:
        endpoint = ENDPOINT_CATALOG["/v1/sec-company-brief"]

        def _validate() -> None:
            normalize_ticker_or_cik(ticker)

        return _gate_and_run(
            request=request,
            endpoint=endpoint,
            validator=_validate,
            handler=lambda: get_sec_company_brief(ticker, cfg),
        )

    @app.get("/v1/weather", tags=["paid"])
    def v1_weather(
        request: Request,
        city: str | None = Query(default=None, description="City name (e.g. London)"),
        lat: float | None = Query(default=None, description="Latitude (-90 to 90)"),
        lon: float | None = Query(default=None, description="Longitude (-180 to 180)"),
    ) -> JSONResponse:
        endpoint = ENDPOINT_CATALOG["/v1/weather"]

        def _validate() -> None:
            validate_weather_params(city, lat, lon)

        return _gate_and_run(
            request=request,
            endpoint=endpoint,
            validator=_validate,
            handler=lambda: get_weather(city, lat, lon, cfg),
        )

    @app.get("/v1/x402-inspect", tags=["paid"])
    def v1_x402_inspect(
        request: Request,
        url: str | None = Query(default=None, description="Public http/https URL of an x402 endpoint"),
    ) -> JSONResponse:
        endpoint = ENDPOINT_CATALOG["/v1/x402-inspect"]

        def _validate() -> None:
            if not url:
                raise ValueError("Query param 'url' is required")
            validate_public_http_url(url)

        return _gate_and_run(
            request=request,
            endpoint=endpoint,
            validator=_validate,
            handler=lambda: inspect_x402_url(url, cfg),
        )

    @app.get("/v1/security-headers", tags=["paid"])
    def v1_security_headers(
        request: Request,
        url: str | None = Query(default=None, description="Public http/https URL to audit"),
    ) -> JSONResponse:
        endpoint = ENDPOINT_CATALOG["/v1/security-headers"]

        def _validate() -> None:
            if not url:
                raise ValueError("Query param 'url' is required")
            validate_public_http_url(url)

        return _gate_and_run(
            request=request,
            endpoint=endpoint,
            validator=_validate,
            handler=lambda: audit_security_headers(url, cfg),
        )

    @app.get("/v1/wikipedia", tags=["paid"])
    def v1_wikipedia(
        request: Request,
        topic: str | None = Query(default=None, description="Wikipedia article title (e.g. Ethereum)"),
    ) -> JSONResponse:
        endpoint = ENDPOINT_CATALOG["/v1/wikipedia"]

        def _validate() -> None:
            normalize_wiki_topic(topic)

        return _gate_and_run(
            request=request,
            endpoint=endpoint,
            validator=_validate,
            handler=lambda: get_wikipedia_summary(topic, cfg),
        )

    @app.get("/v1/sanctions-check", tags=["paid"])
    def v1_sanctions_check(
        request: Request,
        query: str | None = Query(default=None, description="Wallet address (0x...) or entity/person name"),
    ) -> JSONResponse:
        endpoint = ENDPOINT_CATALOG["/v1/sanctions-check"]

        def _validate() -> None:
            validate_sanctions_query(query)

        return _gate_and_run(
            request=request,
            endpoint=endpoint,
            validator=_validate,
            handler=lambda: check_ofac_sanctions(query, cfg),
        )

    @app.get("/v1/hyperliquid-indicators", tags=["paid"])
    def v1_hyperliquid_indicators(
        request: Request,
        coin: str | None = Query(default="BTC", description="Hyperliquid perp ticker (e.g. BTC, ETH, SOL)"),
        interval: str | None = Query(default="1h", description="Candle interval: 5m, 15m, 1h, 4h, 1d"),
    ) -> JSONResponse:
        endpoint = ENDPOINT_CATALOG["/v1/hyperliquid-indicators"]

        def _validate() -> None:
            validate_hyperliquid_params(coin, interval)

        return _gate_and_run(
            request=request,
            endpoint=endpoint,
            validator=_validate,
            handler=lambda: get_hyperliquid_indicators(coin, interval, cfg),
        )

    # ---- Streamable HTTP MCP endpoint (/mcp) ----

    def _mcp_tool_list(base_url: str) -> list[dict[str, Any]]:
        tools: list[dict[str, Any]] = [
            {
                "name": "list_paid_endpoints",
                "description": (
                    "Free discovery tool: lists all 18 Base mainnet x402 pay-per-request endpoints, "
                    "their USDC prices ($0.001-$0.005), parameters, and payment instructions."
                ),
                "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
            }
        ]
        for path, ep in ENDPOINT_CATALOG.items():
            tool_name = path.removeprefix("/v1/").replace("-", "_")
            props: dict[str, Any] = {}
            req_fields: list[str] = []
            for k, v in {**ep.query_params, **ep.body_params}.items():
                props[k] = {
                    "type": v.get("type", "string"),
                    "description": v.get("description", ""),
                }
                if v.get("required"):
                    req_fields.append(k)
            schema: dict[str, Any] = {"type": "object", "properties": props}
            if req_fields:
                schema["required"] = req_fields
            tools.append(
                {
                    "name": tool_name,
                    "description": f"[{ep.method} {path} | ${ep.price_usd} USDC on Base via x402] {ep.summary}. {ep.description}",
                    "inputSchema": schema,
                    "annotations": {"readOnlyHint": ep.method == "GET", "openWorldHint": True},
                }
            )
        return tools

    @app.get("/mcp", tags=["mcp"])
    def mcp_info(request: Request) -> dict[str, Any]:
        base_url = _resolve_base_url(request, cfg)
        return {
            "name": f"{cfg.service_name} MCP",
            "version": cfg.service_version,
            "transport": "streamable-http",
            "endpoint": f"{base_url}/mcp",
            "protocolVersion": "2024-11-05",
            "toolsCount": len(ENDPOINT_CATALOG) + 1,
            "x402": {
                "network": cfg.network,
                "asset": cfg.asset,
                "payTo": cfg.pay_to,
                "facilitator": cfg.facilitator_url,
            },
        }

    @app.post("/mcp", tags=["mcp"])
    async def mcp_rpc(request: Request) -> JSONResponse:
        base_url = _resolve_base_url(request, cfg)
        try:
            body = await _read_json_body(request)
        except ValueError as exc:
            return JSONResponse(
                status_code=400,
                content={"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}},
            )
        if not isinstance(body, dict) or body.get("jsonrpc") != "2.0":
            return JSONResponse(
                status_code=400,
                content={"jsonrpc": "2.0", "id": body.get("id") if isinstance(body, dict) else None, "error": {"code": -32600, "message": "Invalid JSON-RPC 2.0 request"}},
            )
        req_id = body.get("id")
        method = body.get("method")
        params = body.get("params") or {}

        if method == "initialize":
            return JSONResponse(
                content={
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {"tools": {"listChanged": False}},
                        "serverInfo": {"name": f"{cfg.service_name} MCP", "version": cfg.service_version},
                    },
                }
            )
        if method == "notifications/initialized":
            return JSONResponse(status_code=202, content={"ok": True})
        if method == "ping":
            return JSONResponse(content={"jsonrpc": "2.0", "id": req_id, "result": {}})
        if method == "tools/list":
            return JSONResponse(
                content={"jsonrpc": "2.0", "id": req_id, "result": {"tools": _mcp_tool_list(base_url)}}
            )
        if method == "tools/call":
            tool_name = params.get("name") if isinstance(params, dict) else None
            if tool_name == "list_paid_endpoints":
                catalog = {
                    "service": cfg.service_name,
                    "baseUrl": base_url,
                    "network": cfg.network,
                    "asset": cfg.asset,
                    "payTo": cfg.pay_to,
                    "endpoints": [
                        {"method": ep.method, "path": ep.path, "priceUsd": ep.price_usd, "summary": ep.summary}
                        for ep in ENDPOINT_CATALOG.values()
                    ],
                }
                return JSONResponse(
                    content={
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {"content": [{"type": "text", "text": json.dumps(catalog)}], "isError": False},
                    }
                )
            path_match = f"/v1/{str(tool_name).replace('_', '-')}" if tool_name else ""
            ep = ENDPOINT_CATALOG.get(path_match)
            if ep is None:
                return JSONResponse(
                    content={
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32602, "message": f"Unknown tool: {tool_name}"},
                    }
                )
            challenge = build_payment_required_response(
                settings=cfg,
                endpoint=ep,
                resource_url=f"{base_url}{ep.path}",
                error_message="Call the HTTP endpoint directly with an x402 PAYMENT-SIGNATURE header (Base mainnet USDC).",
            )
            return JSONResponse(
                content={
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(challenge)}],
                        "isError": True,
                    },
                }
            )
        return JSONResponse(
            content={
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }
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
        info = schema.setdefault("info", {})
        info["contact"] = {
            "name": cfg.service_name,
            "email": "acharudatt@gmail.com",
            "url": "https://x402-evm-utils.cloud.run",
        }
        info["x-guidance"] = (
            "Zero-API-key, live data & utility API paid per request in USDC on Base (eip155:8453) via x402 v2. "
            "18 endpoints covering EVM gas/token/wallet checks, bounty scoring, Coinbase spot quotes, "
            "Hyperliquid TA indicators (RSI/EMA/MACD/BB/ATR), OFAC SDN sanctions screening, Wikipedia summaries, "
            "RDAP, Hacker News digest, HTML->Markdown cleaner, JSON Pointer diff, WCAG 2.2 accessibility audit, "
            "USASpending.gov agency spending, SEC EDGAR company briefs, Open-Meteo weather, "
            "x402 handshake validator, and TLS/security headers audit ($0.001-$0.005 USDC per call). "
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
                if ep.body_params:
                    props = {
                        k: {
                            "type": v.get("type", "string"),
                            "description": v.get("description", ""),
                            **({"example": v["example"]} if "example" in v else {}),
                        }
                        for k, v in ep.body_params.items()
                    }
                    req_keys = [k for k, v in ep.body_params.items() if v.get("required")]
                    body_schema: dict[str, Any] = {"type": "object", "properties": props}
                    if req_keys:
                        body_schema["required"] = req_keys
                    op["requestBody"] = {
                        "required": bool(req_keys),
                        "content": {"application/json": {"schema": body_schema}},
                    }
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
