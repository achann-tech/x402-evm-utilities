"""Additional zero-API-key live-data and deterministic utility services."""

from __future__ import annotations

import base64
import json
import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from html import unescape
from html.parser import HTMLParser
from typing import Any

from .config import Settings
from .rpc import RpcError
from .services import (
    MAX_REDIRECTS,
    _NoRedirectHandler,
    _safe_fetch_url,
    utc_now_iso,
    validate_public_http_url,
)

# Compliant SEC EDGAR User-Agent header (required by sec.gov)
SEC_USER_AGENT = "BaseIntelX402/1.0 acharudatt@gmail.com"
DEFAULT_USER_AGENT = "BaseIntelX402/1.0 (+https://x402-evm-utils.cloud.run)"

CRYPTO_SYMBOL_RE = re.compile(r"^[A-Z0-9]{1,12}$")
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
TICKER_RE = re.compile(r"^[A-Z0-9.\-]{1,10}$")
NUMERIC_CIK_RE = re.compile(r"^\d{1,10}$")

# Lightweight in-memory TTL caches for large static-ish reference indexes
_CACHE_LOCK = threading.Lock()
_CACHE_TTL_S = 3600.0
_CACHE: dict[str, tuple[float, Any]] = {}

MAX_HTML_INPUT_CHARS = 512 * 1024
MAX_JSON_DIFF_DEPTH = 32
MAX_JSON_DIFF_CHANGES = 2000


def _cache_get(key: str) -> Any | None:
    with _CACHE_LOCK:
        entry = _CACHE.get(key)
        if not entry:
            return None
        expires_at, value = entry
        if time.monotonic() >= expires_at:
            _CACHE.pop(key, None)
            return None
        return value


def _cache_set(key: str, value: Any, ttl_s: float = _CACHE_TTL_S) -> None:
    with _CACHE_LOCK:
        _CACHE[key] = (time.monotonic() + ttl_s, value)


def _fetch_json(
    url: str,
    timeout_s: float = 8.0,
    user_agent: str = DEFAULT_USER_AGENT,
    max_bytes: int = 8 * 1024 * 1024,
) -> Any:
    """Fetch JSON from a known-good public upstream API."""
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": user_agent,
            "Accept": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            raw = resp.read(max_bytes)
    except urllib.error.HTTPError as exc:
        raise RpcError(f"Upstream returned HTTP {exc.code} for {url}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise RpcError(f"Upstream request failed for {url}: {exc}") from exc

    try:
        return json.loads(raw.decode("utf-8", errors="replace"))
    except ValueError as exc:
        raise RpcError(f"Invalid JSON from upstream {url}") from exc


# ---------------------------------------------------------------------------
# 1. GET /v1/crypto-quote?symbols=BTC,ETH,SOL
# ---------------------------------------------------------------------------


def parse_crypto_symbols(raw: str | None) -> list[str]:
    if not raw or not raw.strip():
        return ["BTC", "ETH", "SOL"]
    parts = [p.strip().upper() for p in raw.split(",") if p.strip()]
    if not parts:
        raise ValueError("Query param 'symbols' must contain at least one ticker symbol")
    deduped: list[str] = []
    seen: set[str] = set()
    for sym in parts:
        if not CRYPTO_SYMBOL_RE.match(sym):
            raise ValueError(f"Invalid crypto symbol: {sym!r}")
        if sym not in seen:
            seen.add(sym)
            deduped.append(sym)
    if len(deduped) > 10:
        raise ValueError("Maximum 10 symbols per request")
    return deduped


def _fetch_coinbase_spot(symbol: str, timeout_s: float) -> dict[str, Any]:
    url = f"https://api.coinbase.com/v2/prices/{urllib.parse.quote(symbol)}-USD/spot"
    payload = _fetch_json(url, timeout_s=timeout_s, max_bytes=64 * 1024)
    data = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(data, dict) or "amount" not in data:
        raise RpcError(f"Malformed Coinbase response for {symbol}")
    price_str = str(data["amount"])
    return {
        "symbol": symbol,
        "pair": f"{symbol}-USD",
        "currency": str(data.get("currency") or "USD"),
        "priceUsd": float(price_str),
        "priceStr": price_str,
    }


def get_crypto_quotes(symbols_raw: str | None, settings: Settings) -> dict[str, Any]:
    symbols = parse_crypto_symbols(symbols_raw)
    quotes: list[dict[str, Any]] = []
    errors: dict[str, str] = {}

    with ThreadPoolExecutor(max_workers=min(5, len(symbols))) as pool:
        futs = {
            sym: pool.submit(_fetch_coinbase_spot, sym, settings.http_timeout_s)
            for sym in symbols
        }
        for sym in symbols:
            try:
                quotes.append(futs[sym].result())
            except Exception as exc:
                errors[sym] = str(exc)

    if not quotes:
        raise RpcError(f"All crypto quote lookups failed: {errors}")

    out: dict[str, Any] = {
        "fetchedAt": utc_now_iso(),
        "source": "coinbase_public_spot",
        "currency": "USD",
        "count": len(quotes),
        "quotes": quotes,
    }
    if errors:
        out["errors"] = errors
    return out


# ---------------------------------------------------------------------------
# 2. GET /v1/domain-rdap?domain=example.com
# ---------------------------------------------------------------------------


def normalize_domain(domain: str | None) -> str:
    if not domain or not isinstance(domain, str):
        raise ValueError("Query param 'domain' is required")
    d = domain.strip().lower().rstrip(".")
    if not DOMAIN_RE.match(d):
        raise ValueError(f"Invalid domain name: {domain!r}")
    return d


def _parse_vcard_fn(vcard: Any) -> str | None:
    if not (isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list)):
        return None
    for item in vcard[1]:
        if isinstance(item, list) and len(item) >= 4 and str(item[0]).lower() == "fn":
            val = item[3]
            if isinstance(val, str) and val.strip():
                return val.strip()
    return None


def parse_rdap_response(domain: str, data: dict[str, Any]) -> dict[str, Any]:
    events_map: dict[str, str] = {}
    for ev in data.get("events") or []:
        if isinstance(ev, dict):
            action = str(ev.get("eventAction") or "").strip().lower()
            date = ev.get("eventDate")
            if action and isinstance(date, str):
                key = {
                    "registration": "registration",
                    "expiration": "expiration",
                    "last changed": "lastChanged",
                    "last update of rdap database": "lastUpdateOfRdapDatabase",
                }.get(action, action)
                events_map[key] = date

    nameservers = sorted(
        {
            str(ns.get("ldhName") or "").lower().rstrip(".")
            for ns in (data.get("nameservers") or [])
            if isinstance(ns, dict) and ns.get("ldhName")
        }
    )

    registrar_name: str | None = None
    registrar_iana: str | None = None
    for ent in data.get("entities") or []:
        if not isinstance(ent, dict):
            continue
        roles = [str(r).lower() for r in (ent.get("roles") or [])]
        if "registrar" in roles:
            registrar_name = _parse_vcard_fn(ent.get("vcardArray")) or ent.get("handle")
            for pid in ent.get("publicIds") or []:
                if isinstance(pid, dict) and "iana" in str(pid.get("type") or "").lower():
                    registrar_iana = str(pid.get("identifier") or "")
                    break
            break

    secure_dns = data.get("secureDNS") if isinstance(data.get("secureDNS"), dict) else {}
    return {
        "fetchedAt": utc_now_iso(),
        "source": "rdap.org",
        "domain": str(data.get("ldhName") or domain).lower(),
        "handle": data.get("handle"),
        "status": [str(s) for s in (data.get("status") or [])],
        "dates": events_map,
        "registrar": {
            "name": registrar_name,
            "ianaId": registrar_iana,
        },
        "nameservers": nameservers,
        "dnssecSigned": bool(secure_dns.get("delegationSigned", False)),
        "rdapConformance": [str(c) for c in (data.get("rdapConformance") or [])],
    }


def get_domain_rdap(domain_raw: str | None, settings: Settings) -> dict[str, Any]:
    domain = normalize_domain(domain_raw)
    url = f"https://rdap.org/domain/{urllib.parse.quote(domain)}"
    # Use _safe_fetch_url so redirects to authoritative RDAP servers stay SSRF-checked
    body, _, _ = _safe_fetch_url(url, timeout_s=settings.http_timeout_s)
    try:
        parsed = json.loads(body)
    except ValueError as exc:
        raise RpcError("RDAP upstream returned invalid JSON") from exc
    if not isinstance(parsed, dict):
        raise RpcError("RDAP upstream returned non-object JSON")
    return parse_rdap_response(domain, parsed)


# ---------------------------------------------------------------------------
# 3. GET /v1/hn-digest?limit=15
# ---------------------------------------------------------------------------


def validate_hn_limit(limit: int) -> int:
    if limit < 1 or limit > 30:
        raise ValueError("Query param 'limit' must be between 1 and 30")
    return limit


def get_hn_digest(limit: int, settings: Settings) -> dict[str, Any]:
    count = validate_hn_limit(limit)
    ids = _fetch_json(
        "https://hacker-news.firebaseio.com/v0/topstories.json",
        timeout_s=settings.http_timeout_s,
        max_bytes=256 * 1024,
    )
    if not isinstance(ids, list):
        raise RpcError("Hacker News topstories returned unexpected format")
    selected_ids = [int(i) for i in ids[:count] if isinstance(i, int)]

    def _fetch_item(item_id: int) -> dict[str, Any] | None:
        item = _fetch_json(
            f"https://hacker-news.firebaseio.com/v0/item/{item_id}.json",
            timeout_s=settings.http_timeout_s,
            max_bytes=64 * 1024,
        )
        if not isinstance(item, dict) or item.get("deleted") or item.get("dead"):
            return None
        return {
            "id": item.get("id", item_id),
            "title": item.get("title"),
            "url": item.get("url") or f"https://news.ycombinator.com/item?id={item_id}",
            "score": int(item.get("score") or 0),
            "by": item.get("by"),
            "descendants": int(item.get("descendants") or 0),
            "time": item.get("time"),
            "hnUrl": f"https://news.ycombinator.com/item?id={item_id}",
        }

    stories: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=min(8, max(1, len(selected_ids)))) as pool:
        futs = [pool.submit(_fetch_item, item_id) for item_id in selected_ids]
        for fut in futs:
            try:
                story = fut.result()
                if story is not None:
                    stories.append(story)
            except Exception:
                continue

    if not stories:
        raise RpcError("Failed to fetch any Hacker News stories")

    return {
        "fetchedAt": utc_now_iso(),
        "source": "hacker_news_firebase",
        "count": len(stories),
        "stories": stories,
    }


# ---------------------------------------------------------------------------
# 4. POST /v1/clean-html
# ---------------------------------------------------------------------------

_STRIP_TAGS = {"script", "style", "nav", "footer", "noscript", "svg", "iframe"}
_BLOCK_TAGS = {
    "p",
    "div",
    "section",
    "article",
    "main",
    "header",
    "aside",
    "blockquote",
    "table",
    "tr",
    "ul",
    "ol",
    "dl",
    "dt",
    "dd",
    "figure",
    "figcaption",
}
_VOID_TAGS = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}


class _HtmlToMarkdownParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.skip_depth = 0
        self.in_title = False
        self.in_pre = False
        self.title_parts: list[str] = []
        self.description: str | None = None
        self.md_parts: list[str] = []
        self.text_parts: list[str] = []
        self.link_stack: list[str | None] = []
        self.link_text_parts: list[list[str]] = []

    def _emit_md(self, s: str) -> None:
        if self.link_text_parts:
            self.link_text_parts[-1].append(s)
        else:
            self.md_parts.append(s)

    def _emit_text(self, s: str) -> None:
        self.text_parts.append(s)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_dict = {k.lower(): (v or "") for k, v in attrs}

        if t == "meta" and attr_dict.get("name", "").lower() == "description":
            content = attr_dict.get("content", "").strip()
            if content and not self.description:
                self.description = content
            return

        if t in _STRIP_TAGS:
            if t not in _VOID_TAGS:
                self.skip_depth += 1
            return

        if self.skip_depth > 0:
            return

        if t == "title":
            self.in_title = True
            return

        if t in ("h1", "h2", "h3", "h4", "h5", "h6"):
            level = int(t[1])
            self._emit_md("\n\n" + "#" * level + " ")
            self._emit_text("\n\n")
        elif t == "br":
            self._emit_md("\n")
            self._emit_text("\n")
        elif t == "hr":
            self._emit_md("\n\n---\n\n")
            self._emit_text("\n\n")
        elif t == "li":
            self._emit_md("\n- ")
            self._emit_text("\n- ")
        elif t == "pre":
            self.in_pre = True
            self._emit_md("\n\n```\n")
            self._emit_text("\n\n")
        elif t == "code" and not self.in_pre:
            self._emit_md("`")
        elif t in ("strong", "b"):
            self._emit_md("**")
        elif t in ("em", "i"):
            self._emit_md("*")
        elif t == "blockquote":
            self._emit_md("\n\n> ")
            self._emit_text("\n\n")
        elif t == "a":
            href = attr_dict.get("href", "").strip()
            if href and not href.lower().startswith(("javascript:", "data:", "vbscript:")):
                self.link_stack.append(href)
            else:
                self.link_stack.append(None)
            self.link_text_parts.append([])
        elif t in _BLOCK_TAGS:
            self._emit_md("\n\n")
            self._emit_text("\n\n")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in _STRIP_TAGS:
            if self.skip_depth > 0:
                self.skip_depth -= 1
            return
        if self.skip_depth > 0:
            return
        if t == "title":
            self.in_title = False
            return
        if t in ("h1", "h2", "h3", "h4", "h5", "h6") or t in _BLOCK_TAGS:
            self._emit_md("\n\n")
            self._emit_text("\n\n")
        elif t == "pre":
            self.in_pre = False
            self._emit_md("\n```\n\n")
            self._emit_text("\n\n")
        elif t == "code" and not self.in_pre:
            self._emit_md("`")
        elif t in ("strong", "b"):
            self._emit_md("**")
        elif t in ("em", "i"):
            self._emit_md("*")
        elif t == "a" and self.link_stack:
            href = self.link_stack.pop()
            label_raw = "".join(self.link_text_parts.pop()).strip()
            label = re.sub(r"\s+", " ", label_raw)
            if href and label:
                self._emit_md(f"[{label}]({href})")
            elif label:
                self._emit_md(label)

    def handle_data(self, data: str) -> None:
        if self.skip_depth > 0:
            return
        if self.in_title:
            self.title_parts.append(data)
            return
        if self.in_pre:
            self._emit_md(data)
            self._emit_text(data)
        else:
            collapsed = re.sub(r"[ \t\r\n]+", " ", data)
            if collapsed:
                self._emit_md(collapsed)
                self._emit_text(collapsed)

    def handle_comment(self, data: str) -> None:
        # Comments are intentionally stripped
        return


def _normalize_whitespace_lines(raw: str) -> str:
    lines = [line.strip() if not line.startswith("```") else line for line in raw.splitlines()]
    joined = "\n".join(lines)
    joined = re.sub(r"\n{3,}", "\n\n", joined)
    return joined.strip()


def clean_html_string(
    html: str,
    max_chars: int = 50000,
    source_url: str | None = None,
) -> dict[str, Any]:
    if not isinstance(html, str):
        raise ValueError("'html' must be a string")
    if len(html) > MAX_HTML_INPUT_CHARS:
        raise ValueError(f"HTML input exceeds {MAX_HTML_INPUT_CHARS} character limit")
    if max_chars < 100 or max_chars > 200000:
        raise ValueError("'maxChars' must be between 100 and 200000")

    parser = _HtmlToMarkdownParser()
    parser.feed(html)
    parser.close()

    title = re.sub(r"\s+", " ", "".join(parser.title_parts)).strip() or None
    markdown = _normalize_whitespace_lines("".join(parser.md_parts))
    text = _normalize_whitespace_lines(unescape("".join(parser.text_parts)))

    truncated = False
    if len(markdown) > max_chars:
        markdown = markdown[:max_chars].rstrip()
        truncated = True
    if len(text) > max_chars:
        text = text[:max_chars].rstrip()
        truncated = True

    words = text.split()
    out: dict[str, Any] = {
        "processedAt": utc_now_iso(),
        "title": title,
        "description": parser.description,
        "markdown": markdown,
        "text": text,
        "wordCount": len(words),
        "charCount": len(text),
        "truncated": truncated,
    }
    if source_url:
        out["sourceUrl"] = source_url
    return out


def validate_html_or_url_body(body: Any) -> None:
    if not isinstance(body, dict):
        raise ValueError("JSON body must be an object")
    html = body.get("html")
    url = body.get("url")
    if html is None and url is None:
        raise ValueError("Provide either 'html' (string) or 'url' (public http/https URL)")
    if html is not None:
        if not isinstance(html, str) or not html.strip():
            raise ValueError("'html' must be a non-empty string")
        if len(html) > MAX_HTML_INPUT_CHARS:
            raise ValueError(f"HTML input exceeds {MAX_HTML_INPUT_CHARS} character limit")
    if url is not None:
        if not isinstance(url, str) or not url.strip():
            raise ValueError("'url' must be a non-empty string")
        validate_public_http_url(url)
    if "maxChars" in body and body["maxChars"] is not None:
        mc = body["maxChars"]
        if isinstance(mc, bool) or not isinstance(mc, int) or mc < 100 or mc > 200000:
            raise ValueError("'maxChars' must be an integer between 100 and 200000")


def clean_html_request(body: dict[str, Any], settings: Settings) -> dict[str, Any]:
    validate_html_or_url_body(body)
    max_chars = int(body.get("maxChars") or 50000)
    html = body.get("html")
    if isinstance(html, str) and html.strip():
        return clean_html_string(html, max_chars=max_chars)
    url = str(body["url"]).strip()
    fetched, _, _ = _safe_fetch_url(url, timeout_s=settings.http_timeout_s)
    return clean_html_string(fetched, max_chars=max_chars, source_url=url)


# ---------------------------------------------------------------------------
# 5. POST /v1/diff-json
# ---------------------------------------------------------------------------


def _escape_pointer_token(token: str) -> str:
    return token.replace("~", "~0").replace("/", "~1")


def _json_values_equal(a: Any, b: Any) -> bool:
    # Distinguish bool from int in Python (True == 1 is True!)
    if isinstance(a, bool) != isinstance(b, bool):
        return False
    return type(a) is type(b) and a == b


def diff_json_values(before: Any, after: Any) -> dict[str, Any]:
    added: list[dict[str, Any]] = []
    removed: list[dict[str, Any]] = []
    changed: list[dict[str, Any]] = []
    truncated = False

    def _walk(a: Any, b: Any, path: str, depth: int) -> None:
        nonlocal truncated
        if depth > MAX_JSON_DIFF_DEPTH:
            raise ValueError(f"JSON nesting exceeds maximum depth of {MAX_JSON_DIFF_DEPTH}")
        if len(added) + len(removed) + len(changed) >= MAX_JSON_DIFF_CHANGES:
            truncated = True
            return

        if isinstance(a, dict) and isinstance(b, dict):
            all_keys = sorted(set(a.keys()) | set(b.keys()))
            for k in all_keys:
                child_path = f"{path}/{_escape_pointer_token(str(k))}"
                if k not in a:
                    added.append({"path": child_path, "value": b[k]})
                elif k not in b:
                    removed.append({"path": child_path, "value": a[k]})
                else:
                    _walk(a[k], b[k], child_path, depth + 1)
                if len(added) + len(removed) + len(changed) >= MAX_JSON_DIFF_CHANGES:
                    truncated = True
                    return
            return

        if isinstance(a, list) and isinstance(b, list):
            min_len = min(len(a), len(b))
            for i in range(min_len):
                _walk(a[i], b[i], f"{path}/{i}", depth + 1)
                if len(added) + len(removed) + len(changed) >= MAX_JSON_DIFF_CHANGES:
                    truncated = True
                    return
            for i in range(min_len, len(b)):
                added.append({"path": f"{path}/{i}", "value": b[i]})
                if len(added) + len(removed) + len(changed) >= MAX_JSON_DIFF_CHANGES:
                    truncated = True
                    return
            for i in range(min_len, len(a)):
                removed.append({"path": f"{path}/{i}", "value": a[i]})
                if len(added) + len(removed) + len(changed) >= MAX_JSON_DIFF_CHANGES:
                    truncated = True
                    return
            return

        if not _json_values_equal(a, b):
            changed.append({"path": path or "/", "before": a, "after": b})

    _walk(before, after, "", 0)
    total = len(added) + len(removed) + len(changed)
    return {
        "added": added,
        "removed": removed,
        "changed": changed,
        "summary": {
            "added": len(added),
            "removed": len(removed),
            "changed": len(changed),
            "totalChanges": total,
            "identical": total == 0,
            "truncated": truncated,
        },
    }


def validate_diff_json_body(body: Any) -> None:
    if not isinstance(body, dict):
        raise ValueError("JSON body must be an object containing 'before' and 'after'")
    if "before" not in body or "after" not in body:
        raise ValueError("JSON body must include both 'before' and 'after' keys")


# ---------------------------------------------------------------------------
# 6. POST /v1/accessibility-audit
# ---------------------------------------------------------------------------

_SEVERITY_PENALTY = {
    "critical": 15,
    "serious": 12,
    "moderate": 7,
    "minor": 4,
}


class _AccessibilityAuditParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.has_html_tag = False
        self.html_has_lang = False
        self.has_title = False
        self.in_title = False
        self.title_text: list[str] = []
        self.headings: list[tuple[int, int]] = []
        self.ids_seen: dict[str, int] = {}
        self.duplicate_ids: list[tuple[str, int]] = []
        self.label_for_ids: set[str] = set()
        self.label_depth = 0
        self.images: list[dict[str, Any]] = []
        self.inputs: list[dict[str, Any]] = []
        self.links: list[dict[str, Any]] = []
        self.buttons: list[dict[str, Any]] = []
        self.active_controls: list[dict[str, Any]] = []

    def _has_accessible_name(self, attr_dict: dict[str, str]) -> bool:
        return bool(
            attr_dict.get("aria-label", "").strip()
            or attr_dict.get("aria-labelledby", "").strip()
            or attr_dict.get("title", "").strip()
        )

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        line = self.getpos()[0]
        attr_dict = {k.lower(): (v or "") for k, v in attrs}

        el_id = attr_dict.get("id", "").strip()
        if el_id:
            if el_id in self.ids_seen:
                self.duplicate_ids.append((el_id, line))
            else:
                self.ids_seen[el_id] = line

        if t == "html":
            self.has_html_tag = True
            if attr_dict.get("lang", "").strip():
                self.html_has_lang = True
        elif t == "title":
            self.has_title = True
            self.in_title = True
        elif t in ("h1", "h2", "h3", "h4", "h5", "h6"):
            self.headings.append((int(t[1]), line))
        elif t == "label":
            self.label_depth += 1
            for_id = attr_dict.get("for", "").strip()
            if for_id:
                self.label_for_ids.add(for_id)
        elif t == "img":
            has_alt_attr = any(k.lower() == "alt" for k, _ in attrs)
            alt_val = attr_dict.get("alt", "").strip()
            is_decorative = attr_dict.get("role", "").lower() == "presentation" or attr_dict.get("aria-hidden", "").lower() == "true"
            self.images.append(
                {
                    "line": line,
                    "src": attr_dict.get("src", ""),
                    "hasAlt": has_alt_attr,
                    "alt": alt_val,
                    "decorative": is_decorative,
                }
            )
            # An img with non-empty alt provides accessible text to enclosing <a>/<button>
            if alt_val and self.active_controls:
                for ctrl in self.active_controls:
                    ctrl["hasText"] = True
        elif t in ("input", "select", "textarea"):
            input_type = attr_dict.get("type", "text").lower() if t == "input" else t
            if t == "input" and input_type in ("hidden", "submit", "button", "reset", "image"):
                return
            self.inputs.append(
                {
                    "tag": t,
                    "type": input_type,
                    "id": el_id,
                    "name": attr_dict.get("name", ""),
                    "line": line,
                    "wrappedInLabel": self.label_depth > 0,
                    "hasAriaOrTitle": self._has_accessible_name(attr_dict),
                }
            )
        elif t == "a":
            ctrl = {
                "tag": "a",
                "href": attr_dict.get("href", ""),
                "line": line,
                "hasAriaOrTitle": self._has_accessible_name(attr_dict),
                "hasText": False,
            }
            self.links.append(ctrl)
            self.active_controls.append(ctrl)
        elif t == "button":
            ctrl = {
                "tag": "button",
                "line": line,
                "hasAriaOrTitle": self._has_accessible_name(attr_dict),
                "hasText": False,
            }
            self.buttons.append(ctrl)
            self.active_controls.append(ctrl)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "title":
            self.in_title = False
        elif t == "label" and self.label_depth > 0:
            self.label_depth -= 1
        elif t in ("a", "button"):
            for i in range(len(self.active_controls) - 1, -1, -1):
                if self.active_controls[i]["tag"] == t:
                    self.active_controls.pop(i)
                    break

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title_text.append(data)
        if data.strip() and self.active_controls:
            for ctrl in self.active_controls:
                ctrl["hasText"] = True


def audit_html_accessibility(html: str, source_url: str | None = None) -> dict[str, Any]:
    if not isinstance(html, str) or not html.strip():
        raise ValueError("'html' must be a non-empty string")
    if len(html) > MAX_HTML_INPUT_CHARS:
        raise ValueError(f"HTML input exceeds {MAX_HTML_INPUT_CHARS} character limit")

    parser = _AccessibilityAuditParser()
    parser.feed(html)
    parser.close()

    issues: list[dict[str, Any]] = []

    def _add(rule: str, wcag: str, severity: str, message: str, element: str, line: int | None = None) -> None:
        item: dict[str, Any] = {
            "rule": rule,
            "wcag": wcag,
            "severity": severity,
            "message": message,
            "element": element,
        }
        if line is not None:
            item["line"] = line
        issues.append(item)

    # 1. Missing html[lang]
    if not parser.has_html_tag or not parser.html_has_lang:
        _add("html-has-lang", "3.1.1", "serious", "Document <html> element is missing a non-empty lang attribute.", "<html>", 1)

    # 2. Missing or empty <title>
    if not parser.has_title or not "".join(parser.title_text).strip():
        _add("document-title", "2.4.2", "moderate", "Document is missing a non-empty <title> element.", "<title>")

    # 3. Missing img alt
    for img in parser.images:
        if not img["hasAlt"] and not img["decorative"]:
            snippet = f'<img src="{img["src"][:80]}">' if img["src"] else "<img>"
            _add("img-alt", "1.1.1", "serious", "Image is missing an alt attribute.", snippet, img["line"])

    # 4. Heading checks: skipped levels & missing h1
    if parser.headings:
        levels = [lv for lv, _ in parser.headings]
        if 1 not in levels:
            _add("page-has-heading-one", "1.3.1", "minor", "Page contains headings but no <h1> heading.", f"<h{levels[0]}>", parser.headings[0][1])
        prev_lv = parser.headings[0][0]
        for lv, ln in parser.headings[1:]:
            if lv > prev_lv + 1:
                _add(
                    "heading-order",
                    "1.3.1",
                    "moderate",
                    f"Heading level skipped from <h{prev_lv}> to <h{lv}>.",
                    f"<h{lv}>",
                    ln,
                )
            prev_lv = lv

    # 5. Unlabeled form controls
    for inp in parser.inputs:
        has_for_label = bool(inp["id"] and inp["id"] in parser.label_for_ids)
        if not (has_for_label or inp["wrappedInLabel"] or inp["hasAriaOrTitle"]):
            _add(
                "label",
                "4.1.2",
                "critical",
                f"Form control <{inp['tag']}> has no associated label, aria-label, aria-labelledby, or title.",
                f"<{inp['tag']} type=\"{inp['type']}\">",
                inp["line"],
            )

    # 6. Empty links
    for lnk in parser.links:
        if not lnk["hasText"] and not lnk["hasAriaOrTitle"]:
            _add(
                "link-name",
                "2.4.4",
                "serious",
                "Link <a> has no discernible text or accessible name.",
                f'<a href="{lnk["href"][:60]}">',
                lnk["line"],
            )

    # 7. Empty buttons
    for btn in parser.buttons:
        if not btn["hasText"] and not btn["hasAriaOrTitle"]:
            _add(
                "button-name",
                "4.1.2",
                "serious",
                "Button <button> has no discernible text or accessible name.",
                "<button>",
                btn["line"],
            )

    # 8. Duplicate IDs
    for dup_id, ln in parser.duplicate_ids:
        _add(
            "duplicate-id",
            "4.1.1",
            "moderate",
            f"Duplicate id attribute {dup_id!r} found in document.",
            f'id="{dup_id}"',
            ln,
        )

    # Calculate deterministic score 0-100
    penalty = sum(_SEVERITY_PENALTY.get(i["severity"], 5) for i in issues)
    score = max(0, min(100, 100 - penalty))
    if score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 55:
        grade = "D"
    else:
        grade = "F"

    by_severity: dict[str, int] = {}
    by_rule: dict[str, int] = {}
    for issue in issues:
        sev = issue["severity"]
        rule = issue["rule"]
        by_severity[sev] = by_severity.get(sev, 0) + 1
        by_rule[rule] = by_rule.get(rule, 0) + 1

    out: dict[str, Any] = {
        "auditedAt": utc_now_iso(),
        "standard": "WCAG 2.2 (static HTML heuristics)",
        "score": score,
        "grade": grade,
        "passed": score >= 80 and by_severity.get("critical", 0) == 0,
        "summary": {
            "totalIssues": len(issues),
            "bySeverity": by_severity,
            "byRule": by_rule,
        },
        "stats": {
            "images": len(parser.images),
            "links": len(parser.links),
            "buttons": len(parser.buttons),
            "inputs": len(parser.inputs),
            "headings": len(parser.headings),
        },
        "issues": issues,
    }
    if source_url:
        out["sourceUrl"] = source_url
    return out


def accessibility_audit_request(body: dict[str, Any], settings: Settings) -> dict[str, Any]:
    validate_html_or_url_body(body)
    html = body.get("html")
    if isinstance(html, str) and html.strip():
        return audit_html_accessibility(html)
    url = str(body["url"]).strip()
    fetched, _, _ = _safe_fetch_url(url, timeout_s=settings.http_timeout_s)
    return audit_html_accessibility(fetched, source_url=url)


# ---------------------------------------------------------------------------
# 7. GET /v1/federal-spending?agency=DOD&fiscal_year=2026
# ---------------------------------------------------------------------------


def validate_fiscal_year(fiscal_year: int) -> int:
    if fiscal_year < 2017 or fiscal_year > 2030:
        raise ValueError("Query param 'fiscal_year' must be between 2017 and 2030")
    return fiscal_year


def _get_usaspending_agencies(timeout_s: float) -> list[dict[str, Any]]:
    cached = _cache_get("usaspending_toptier_agencies")
    if cached is not None:
        return cached
    data = _fetch_json(
        "https://api.usaspending.gov/api/v2/references/toptier_agencies/",
        timeout_s=timeout_s,
    )
    results = data.get("results") if isinstance(data, dict) else None
    if not isinstance(results, list) or not results:
        raise RpcError("USASpending toptier_agencies returned empty response")
    _cache_set("usaspending_toptier_agencies", results)
    return results


def _resolve_agency(query: str, agencies: list[dict[str, Any]]) -> dict[str, Any]:
    q = query.strip()
    q_upper = q.upper()
    q_lower = q.lower()
    for a in agencies:
        if str(a.get("abbreviation") or "").upper() == q_upper:
            return a
        if str(a.get("toptier_code") or "") == q:
            return a
    for a in agencies:
        if q_lower in str(a.get("agency_name") or "").lower():
            return a
    raise ValueError(f"Unknown USASpending agency: {query!r} (try DOD, HHS, NASA, DOE, DHS, or a 3-digit toptier code)")


def get_federal_spending(
    agency: str | None,
    fiscal_year: int,
    settings: Settings,
) -> dict[str, Any]:
    fy = validate_fiscal_year(fiscal_year)
    agency_query = (agency or "DOD").strip()
    if not agency_query:
        raise ValueError("Query param 'agency' cannot be empty")

    agencies = _get_usaspending_agencies(settings.http_timeout_s)
    matched = _resolve_agency(agency_query, agencies)
    code = str(matched["toptier_code"])

    with ThreadPoolExecutor(max_workers=3) as pool:
        f_ov = pool.submit(
            _fetch_json,
            f"https://api.usaspending.gov/api/v2/agency/{code}/?fiscal_year={fy}",
            settings.http_timeout_s,
        )
        f_aw = pool.submit(
            _fetch_json,
            f"https://api.usaspending.gov/api/v2/agency/{code}/awards/?fiscal_year={fy}",
            settings.http_timeout_s,
        )
        f_br = pool.submit(
            _fetch_json,
            f"https://api.usaspending.gov/api/v2/agency/{code}/budgetary_resources/",
            settings.http_timeout_s,
        )
        overview = f_ov.result()
        awards = f_aw.result()
        budget_res = f_br.result()

    fy_budget: dict[str, Any] | None = None
    if isinstance(budget_res, dict):
        for row in budget_res.get("agency_data_by_year") or []:
            if isinstance(row, dict) and int(row.get("fiscal_year") or 0) == fy:
                fy_budget = {
                    "fiscalYear": fy,
                    "totalBudgetaryResources": row.get("agency_budgetary_resources"),
                    "totalObligated": row.get("agency_total_obligated"),
                    "totalOutlaid": row.get("agency_total_outlaid"),
                    "totalFederalBudgetaryResources": row.get("total_federal_budgetary_resources"),
                }
                break

    return {
        "fetchedAt": utc_now_iso(),
        "source": "usaspending_gov",
        "abbreviation": overview.get("abbreviation") or matched.get("abbreviation"),
        "toptierCode": code,
        "agencyName": overview.get("name") or matched.get("agency_name"),
        "fiscalYear": fy,
        "mission": overview.get("mission"),
        "website": overview.get("website"),
        "subtierAgencyCount": overview.get("subtier_agency_count"),
        "budgetaryResources": fy_budget,
        "awards": {
            "obligations": awards.get("obligations") if isinstance(awards, dict) else None,
            "transactionCount": awards.get("transaction_count") if isinstance(awards, dict) else None,
            "latestActionDate": awards.get("latest_action_date") if isinstance(awards, dict) else None,
        },
        "toptierSnapshot": {
            "activeFiscalYear": matched.get("active_fy"),
            "activeFiscalQuarter": matched.get("active_fq"),
            "budgetAuthorityAmount": matched.get("budget_authority_amount"),
            "obligatedAmount": matched.get("obligated_amount"),
            "outlayAmount": matched.get("outlay_amount"),
            "percentageOfTotalBudgetAuthority": matched.get("percentage_of_total_budget_authority"),
        },
    }


# ---------------------------------------------------------------------------
# 8. GET /v1/sec-company-brief?ticker=AAPL
# ---------------------------------------------------------------------------


def normalize_ticker_or_cik(raw: str | None) -> str:
    if not raw or not isinstance(raw, str):
        raise ValueError("Query param 'ticker' is required")
    val = raw.strip().upper()
    if not (TICKER_RE.match(val) or NUMERIC_CIK_RE.match(val)):
        raise ValueError(f"Invalid ticker or CIK: {raw!r}")
    return val


def _get_sec_tickers(timeout_s: float) -> dict[str, Any]:
    cached = _cache_get("sec_company_tickers")
    if cached is not None:
        return cached
    data = _fetch_json(
        "https://www.sec.gov/files/company_tickers.json",
        timeout_s=timeout_s,
        user_agent=SEC_USER_AGENT,
        max_bytes=10 * 1024 * 1024,
    )
    if not isinstance(data, dict) or not data:
        raise RpcError("SEC company_tickers.json returned empty response")
    _cache_set("sec_company_tickers", data)
    return data


def _resolve_cik(ticker_or_cik: str, tickers_map: dict[str, Any]) -> tuple[str, str | None]:
    if NUMERIC_CIK_RE.match(ticker_or_cik):
        return ticker_or_cik.zfill(10), None
    for entry in tickers_map.values():
        if isinstance(entry, dict) and str(entry.get("ticker") or "").upper() == ticker_or_cik:
            return str(entry["cik_str"]).zfill(10), str(entry["ticker"]).upper()
    raise ValueError(f"Ticker {ticker_or_cik!r} not found in SEC EDGAR registry")


def parse_sec_submissions(
    cik10: str,
    requested_ticker: str,
    sub: dict[str, Any],
    max_filings: int = 10,
) -> dict[str, Any]:
    cik_num = str(int(cik10))
    recent = (sub.get("filings") or {}).get("recent") or {}
    forms = recent.get("form") or []
    filing_dates = recent.get("filingDate") or []
    report_dates = recent.get("reportDate") or []
    accessions = recent.get("accessionNumber") or []
    primary_docs = recent.get("primaryDocument") or []
    primary_descs = recent.get("primaryDocDescription") or []

    filings: list[dict[str, Any]] = []
    for i in range(min(max_filings, len(forms))):
        acc = str(accessions[i]) if i < len(accessions) else ""
        acc_clean = acc.replace("-", "")
        doc = str(primary_docs[i]) if i < len(primary_docs) else ""
        doc_url = (
            f"https://www.sec.gov/Archives/edgar/data/{cik_num}/{acc_clean}/{doc}"
            if acc_clean and doc
            else None
        )
        filings.append(
            {
                "form": forms[i],
                "filingDate": filing_dates[i] if i < len(filing_dates) else None,
                "reportDate": report_dates[i] if i < len(report_dates) else None,
                "accessionNumber": acc or None,
                "primaryDocument": doc or None,
                "description": primary_descs[i] if i < len(primary_descs) else None,
                "documentUrl": doc_url,
            }
        )

    tickers = sub.get("tickers") or []
    primary_ticker = requested_ticker if not NUMERIC_CIK_RE.match(requested_ticker) else (tickers[0] if tickers else requested_ticker)

    return {
        "fetchedAt": utc_now_iso(),
        "source": "sec_edgar",
        "ticker": primary_ticker,
        "tickers": tickers,
        "cik": cik10,
        "name": sub.get("name"),
        "entityType": sub.get("entityType"),
        "sic": sub.get("sic"),
        "sicDescription": sub.get("sicDescription"),
        "exchanges": sub.get("exchanges") or [],
        "category": sub.get("category"),
        "fiscalYearEnd": sub.get("fiscalYearEnd"),
        "stateOfIncorporation": sub.get("stateOfIncorporation"),
        "website": sub.get("website"),
        "investorWebsite": sub.get("investorWebsite"),
        "formerNames": (sub.get("formerNames") or [])[:5],
        "businessAddress": (sub.get("addresses") or {}).get("business"),
        "recentFilings": filings,
    }


def get_sec_company_brief(ticker_raw: str | None, settings: Settings) -> dict[str, Any]:
    token = normalize_ticker_or_cik(ticker_raw)
    if NUMERIC_CIK_RE.match(token):
        cik10 = token.zfill(10)
    else:
        tickers_map = _get_sec_tickers(settings.http_timeout_s)
        cik10, _ = _resolve_cik(token, tickers_map)

    sub = _fetch_json(
        f"https://data.sec.gov/submissions/CIK{cik10}.json",
        timeout_s=settings.http_timeout_s,
        user_agent=SEC_USER_AGENT,
        max_bytes=8 * 1024 * 1024,
    )
    if not isinstance(sub, dict):
        raise RpcError(f"SEC EDGAR returned non-object JSON for CIK {cik10}")
    return parse_sec_submissions(cik10, token, sub)


# ---------------------------------------------------------------------------
# Shared SSRF-safe full HTTP response helper (status, headers, body)
# ---------------------------------------------------------------------------


def _safe_fetch_full(
    url: str,
    timeout_s: float = 8.0,
    max_bytes: int = 256 * 1024,
) -> tuple[int, dict[str, str], bytes, str]:
    """Fetch a public URL returning (status, lowercase_headers, body_bytes, final_url)."""
    current = validate_public_http_url(url)
    opener = urllib.request.build_opener(_NoRedirectHandler())

    for _ in range(MAX_REDIRECTS + 1):
        req = urllib.request.Request(
            current,
            headers={
                "User-Agent": DEFAULT_USER_AGENT,
                "Accept": "*/*",
            },
        )
        try:
            with opener.open(req, timeout=timeout_s) as resp:
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                raw = resp.read(max_bytes)
                return int(getattr(resp, "status", 200)), hdrs, raw, current
        except urllib.error.HTTPError as exc:
            hdrs = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
            if exc.code in (301, 302, 303, 307, 308):
                loc = hdrs.get("location")
                if not loc:
                    raw = exc.read(max_bytes) if exc.fp else b""
                    return int(exc.code), hdrs, raw, current
                next_url = urllib.parse.urljoin(current, loc)
                current = validate_public_http_url(next_url)
                continue
            raw = exc.read(max_bytes) if exc.fp else b""
            return int(exc.code), hdrs, raw, current
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise RpcError(f"Failed to fetch target URL: {exc}") from exc

    raise RpcError("Too many redirects fetching target URL")


# ---------------------------------------------------------------------------
# 9. GET /v1/weather?lat=37.77&lon=-122.42  (or ?city=London)
# ---------------------------------------------------------------------------

_WMO_WEATHER_CODES: dict[int, str] = {
    0: "Clear sky",
    1: "Mainly clear",
    2: "Partly cloudy",
    3: "Overcast",
    45: "Fog",
    48: "Depositing rime fog",
    51: "Light drizzle",
    53: "Moderate drizzle",
    55: "Dense drizzle",
    56: "Light freezing drizzle",
    57: "Dense freezing drizzle",
    61: "Slight rain",
    63: "Moderate rain",
    65: "Heavy rain",
    66: "Light freezing rain",
    67: "Heavy freezing rain",
    71: "Slight snow fall",
    73: "Moderate snow fall",
    75: "Heavy snow fall",
    77: "Snow grains",
    80: "Slight rain showers",
    81: "Moderate rain showers",
    82: "Violent rain showers",
    85: "Slight snow showers",
    86: "Heavy snow showers",
    95: "Thunderstorm",
    96: "Thunderstorm with slight hail",
    99: "Thunderstorm with heavy hail",
}


def validate_weather_params(
    city: str | None,
    lat: float | None,
    lon: float | None,
) -> None:
    has_city = bool(city and city.strip())
    has_lat = lat is not None
    has_lon = lon is not None
    if not has_city and not (has_lat and has_lon):
        raise ValueError("Provide either 'city' or both 'lat' and 'lon' query parameters")
    if has_lat != has_lon and not has_city:
        raise ValueError("Both 'lat' and 'lon' must be provided together")
    if has_lat and not (-90.0 <= float(lat) <= 90.0):
        raise ValueError("Query param 'lat' must be between -90 and 90")
    if has_lon and not (-180.0 <= float(lon) <= 180.0):
        raise ValueError("Query param 'lon' must be between -180 and 180")
    if has_city and len(city.strip()) > 120:
        raise ValueError("Query param 'city' is too long")


def get_weather(
    city: str | None,
    lat: float | None,
    lon: float | None,
    settings: Settings,
) -> dict[str, Any]:
    validate_weather_params(city, lat, lon)
    location_meta: dict[str, Any]
    if lat is not None and lon is not None:
        target_lat, target_lon = float(lat), float(lon)
        location_meta = {
            "name": city.strip() if city and city.strip() else f"{target_lat:.4f},{target_lon:.4f}",
            "latitude": target_lat,
            "longitude": target_lon,
        }
    else:
        q = urllib.parse.quote(str(city).strip())
        geo = _fetch_json(
            f"https://geocoding-api.open-meteo.com/v1/search?name={q}&count=1&format=json",
            timeout_s=settings.http_timeout_s,
            max_bytes=64 * 1024,
        )
        results = geo.get("results") if isinstance(geo, dict) else None
        if not isinstance(results, list) or not results:
            raise ValueError(f"City not found via Open-Meteo geocoding: {city!r}")
        best = results[0]
        target_lat = float(best["latitude"])
        target_lon = float(best["longitude"])
        location_meta = {
            "name": best.get("name"),
            "admin1": best.get("admin1"),
            "country": best.get("country"),
            "countryCode": best.get("country_code"),
            "latitude": target_lat,
            "longitude": target_lon,
            "timezone": best.get("timezone"),
        }

    wx_url = (
        f"https://api.open-meteo.com/v1/forecast"
        f"?latitude={target_lat}&longitude={target_lon}"
        f"&current=temperature_2m,relative_humidity_2m,apparent_temperature,precipitation,weather_code,wind_speed_10m,wind_direction_10m"
        f"&daily=temperature_2m_max,temperature_2m_min,precipitation_sum,weather_code"
        f"&timezone=auto&forecast_days=3"
    )
    wx = _fetch_json(wx_url, timeout_s=settings.http_timeout_s, max_bytes=128 * 1024)
    if not isinstance(wx, dict) or not isinstance(wx.get("current"), dict):
        raise RpcError("Open-Meteo returned unexpected forecast payload")

    cur = wx["current"]
    w_code = int(cur.get("weather_code")) if cur.get("weather_code") is not None else None
    daily_raw = wx.get("daily") if isinstance(wx.get("daily"), dict) else {}
    times = daily_raw.get("time") or []
    t_max = daily_raw.get("temperature_2m_max") or []
    t_min = daily_raw.get("temperature_2m_min") or []
    precip = daily_raw.get("precipitation_sum") or []
    d_codes = daily_raw.get("weather_code") or []

    daily_out: list[dict[str, Any]] = []
    for i, day in enumerate(times):
        dc = int(d_codes[i]) if i < len(d_codes) and d_codes[i] is not None else None
        daily_out.append(
            {
                "date": day,
                "tempMinC": t_min[i] if i < len(t_min) else None,
                "tempMaxC": t_max[i] if i < len(t_max) else None,
                "precipitationMm": precip[i] if i < len(precip) else None,
                "weatherCode": dc,
                "condition": _WMO_WEATHER_CODES.get(dc, "Unknown") if dc is not None else None,
            }
        )

    location_meta.setdefault("timezone", wx.get("timezone"))
    return {
        "fetchedAt": utc_now_iso(),
        "source": "open-meteo",
        "location": location_meta,
        "current": {
            "time": cur.get("time"),
            "temperatureC": cur.get("temperature_2m"),
            "apparentTemperatureC": cur.get("apparent_temperature"),
            "humidityPct": cur.get("relative_humidity_2m"),
            "precipitationMm": cur.get("precipitation"),
            "windSpeedKmh": cur.get("wind_speed_10m"),
            "windDirectionDeg": cur.get("wind_direction_10m"),
            "weatherCode": w_code,
            "condition": _WMO_WEATHER_CODES.get(w_code, "Unknown") if w_code is not None else None,
        },
        "daily": daily_out,
    }


# ---------------------------------------------------------------------------
# 10. GET /v1/x402-inspect?url=https://...
# ---------------------------------------------------------------------------


def _score_to_grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 55:
        return "D"
    return "F"


def evaluate_x402_response(
    url: str,
    status: int,
    headers: dict[str, str],
    body_bytes: bytes,
    well_known: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Deterministic x402 v1/v2 & CDP Bazaar compliance evaluator."""
    issues: list[str] = []
    score = 0
    x402_detected = status == 402
    decoded_header: dict[str, Any] | None = None
    body_json: dict[str, Any] | None = None

    pr_header = headers.get("payment-required")
    if pr_header:
        try:
            decoded_header = json.loads(base64.b64decode(pr_header.strip()).decode("utf-8"))
            score += 20
        except Exception:
            issues.append("PAYMENT-REQUIRED header is present but not valid base64 JSON.")
    elif status == 402:
        issues.append("Missing PAYMENT-REQUIRED header on HTTP 402 response (required by x402 v2).")

    if body_bytes:
        try:
            parsed = json.loads(body_bytes.decode("utf-8", errors="replace"))
            if isinstance(parsed, dict):
                body_json = parsed
        except ValueError:
            if status == 402:
                issues.append("HTTP 402 response body is not valid JSON.")

    challenge = decoded_header if isinstance(decoded_header, dict) else body_json
    version = challenge.get("x402Version") if isinstance(challenge, dict) else None
    accepts = challenge.get("accepts") if isinstance(challenge, dict) else None
    extensions = challenge.get("extensions") if isinstance(challenge, dict) else None
    bazaar_compliant = False
    networks: list[str] = []
    pay_to_list: list[str] = []
    assets: list[str] = []

    if status == 402:
        score += 20
    else:
        issues.append(f"Expected HTTP 402 Payment Required, got HTTP {status}.")

    if version in (1, 2):
        score += 10
        x402_detected = True
    elif status == 402:
        issues.append("Missing or unsupported x402Version (expected 1 or 2).")

    if isinstance(accepts, list) and accepts:
        score += 20
        has_extra = False
        for acc in accepts:
            if not isinstance(acc, dict):
                continue
            if acc.get("network"):
                networks.append(str(acc["network"]))
            if acc.get("payTo"):
                pay_to_list.append(str(acc["payTo"]))
            if acc.get("asset"):
                assets.append(str(acc["asset"]))
            if isinstance(acc.get("extra"), dict) and acc["extra"].get("name") and acc["extra"].get("version"):
                has_extra = True
        if has_extra:
            score += 10
        else:
            issues.append("accepts[].extra is missing EIP-712 domain metadata (name/version).")
    elif status == 402:
        issues.append("Missing or empty accepts[] array in 402 challenge.")

    bazaar = extensions.get("bazaar") if isinstance(extensions, dict) else None
    if isinstance(bazaar, dict):
        info = bazaar.get("info")
        if isinstance(info, dict) and isinstance(info.get("input"), dict) and isinstance(info.get("output"), dict):
            bazaar_compliant = True
            score += 10
        else:
            issues.append("extensions.bazaar present but missing info.input or info.output.")
    elif status == 402:
        issues.append("Missing extensions.bazaar metadata (needed for Coinbase CDP Bazaar auto-indexing).")

    well_known_found = isinstance(well_known, dict) and bool(well_known.get("services") or well_known.get("accepts"))
    if well_known_found:
        score += 10
    else:
        issues.append("No valid /.well-known/x402.json manifest discovered at origin.")

    score = max(0, min(100, score))
    return {
        "inspectedAt": utc_now_iso(),
        "url": url,
        "httpStatus": status,
        "x402Detected": x402_detected,
        "x402Version": version,
        "hasPaymentRequiredHeader": bool(pr_header),
        "bazaarCompliant": bazaar_compliant,
        "wellKnownFound": well_known_found,
        "wellKnownServiceCount": len(well_known.get("services") or []) if isinstance(well_known, dict) else 0,
        "networks": sorted(set(networks)),
        "assets": sorted(set(assets)),
        "payTo": sorted(set(pay_to_list)),
        "score": score,
        "grade": _score_to_grade(score),
        "issues": issues,
    }


def inspect_x402_url(url_raw: str | None, settings: Settings) -> dict[str, Any]:
    if not url_raw:
        raise ValueError("Query param 'url' is required")
    validated = validate_public_http_url(url_raw)
    status, headers, body_bytes, final_url = _safe_fetch_full(validated, timeout_s=settings.http_timeout_s)

    parsed = urllib.parse.urlparse(final_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    well_known: dict[str, Any] | None = None
    try:
        wk_status, _, wk_body, _ = _safe_fetch_full(
            f"{origin}/.well-known/x402.json",
            timeout_s=min(4.0, settings.http_timeout_s),
        )
        if wk_status == 200:
            candidate = json.loads(wk_body.decode("utf-8", errors="replace"))
            if isinstance(candidate, dict):
                well_known = candidate
    except Exception:
        well_known = None

    return evaluate_x402_response(final_url, status, headers, body_bytes, well_known=well_known)


# ---------------------------------------------------------------------------
# 11. GET /v1/security-headers?url=https://...
# ---------------------------------------------------------------------------


def _probe_tls(hostname: str, port: int, timeout_s: float = 5.0) -> dict[str, Any]:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=timeout_s) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert() or {}
                cipher = ssock.cipher()
                return {
                    "valid": True,
                    "protocol": ssock.version(),
                    "cipher": cipher[0] if cipher else None,
                    "notAfter": cert.get("notAfter"),
                    "notBefore": cert.get("notBefore"),
                }
    except Exception as exc:
        return {"valid": False, "error": f"{type(exc).__name__}: {exc}"}


def evaluate_security_headers(
    url: str,
    status: int,
    headers: dict[str, str],
    tls_info: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Deterministic HTTP security headers + TLS audit scorer (0-100, A-F)."""
    is_https = url.lower().startswith("https://")
    checks: list[tuple[str, int, str]] = [
        ("strict-transport-security", 20, "Add Strict-Transport-Security (e.g. max-age=31536000; includeSubDomains)."),
        ("content-security-policy", 25, "Add a Content-Security-Policy header to mitigate XSS and injection attacks."),
        ("x-frame-options", 10, "Add X-Frame-Options: DENY or SAMEORIGIN (or CSP frame-ancestors)."),
        ("x-content-type-options", 10, "Add X-Content-Type-Options: nosniff."),
        ("referrer-policy", 10, "Add Referrer-Policy (e.g. strict-origin-when-cross-origin)."),
        ("permissions-policy", 10, "Add Permissions-Policy to restrict browser features."),
    ]

    score = 0
    header_results: dict[str, dict[str, Any]] = {}
    recommendations: list[str] = []

    if is_https and (tls_info is None or tls_info.get("valid")):
        score += 15
    elif not is_https:
        recommendations.append("Serve the endpoint over HTTPS instead of plaintext HTTP.")
    else:
        recommendations.append("Fix TLS certificate or handshake validation error.")

    for name, weight, rec in checks:
        val = headers.get(name)
        present = bool(val and val.strip())
        header_results[name] = {"present": present, "value": val}
        if present:
            score += weight
        else:
            recommendations.append(rec)

    # Extra info (not scored)
    server_banner = headers.get("server")
    powered_by = headers.get("x-powered-by")
    if powered_by:
        recommendations.append("Consider removing X-Powered-By to reduce technology fingerprinting.")

    score = max(0, min(100, score))
    return {
        "auditedAt": utc_now_iso(),
        "url": url,
        "httpStatus": status,
        "https": is_https,
        "score": score,
        "grade": _score_to_grade(score),
        "headers": header_results,
        "fingerprinting": {
            "server": server_banner,
            "xPoweredBy": powered_by,
        },
        "tls": tls_info,
        "recommendations": recommendations,
    }


def audit_security_headers(url_raw: str | None, settings: Settings) -> dict[str, Any]:
    if not url_raw:
        raise ValueError("Query param 'url' is required")
    validated = validate_public_http_url(url_raw)
    status, headers, _, final_url = _safe_fetch_full(
        validated,
        timeout_s=settings.http_timeout_s,
        max_bytes=16 * 1024,
    )
    parsed = urllib.parse.urlparse(final_url)
    tls_info: dict[str, Any] | None = None
    if parsed.scheme == "https" and parsed.hostname:
        tls_info = _probe_tls(parsed.hostname, parsed.port or 443, timeout_s=min(5.0, settings.http_timeout_s))
    return evaluate_security_headers(final_url, status, headers, tls_info=tls_info)


# ---------------------------------------------------------------------------
# 12. GET /v1/wikipedia?topic=Ethereum
# ---------------------------------------------------------------------------

WIKI_USER_AGENT = "BaseIntelX402/1.2 (acharudatt@gmail.com; https://x402-evm-utils.cloud.run)"


def normalize_wiki_topic(topic_raw: str | None) -> str:
    if not topic_raw or not topic_raw.strip():
        raise ValueError("Query param 'topic' is required")
    cleaned = topic_raw.strip()
    if len(cleaned) > 200:
        raise ValueError("Query param 'topic' must be at most 200 characters")
    return cleaned.replace(" ", "_")


def get_wikipedia_summary(topic_raw: str | None, settings: Settings) -> dict[str, Any]:
    topic = normalize_wiki_topic(topic_raw)
    encoded = urllib.parse.quote(topic, safe="()")
    url = f"https://en.wikipedia.org/api/rest_v1/page/summary/{encoded}"
    data = _fetch_json(
        url,
        timeout_s=settings.http_timeout_s,
        user_agent=WIKI_USER_AGENT,
        max_bytes=512 * 1024,
    )
    if not isinstance(data, dict):
        raise RpcError("Wikipedia returned unexpected payload")
    content_urls = data.get("content_urls") or {}
    desktop_url = (content_urls.get("desktop") or {}).get("page")
    thumb = (data.get("thumbnail") or {}).get("source")
    return {
        "source": "wikipedia_rest_v1",
        "fetchedAt": utc_now_iso(),
        "query": topic_raw.strip() if topic_raw else topic,
        "title": data.get("title"),
        "type": data.get("type"),
        "description": data.get("description"),
        "extract": data.get("extract"),
        "wikibaseItem": data.get("wikibase_item"),
        "pageId": data.get("pageid"),
        "lang": data.get("lang", "en"),
        "thumbnail": thumb,
        "url": desktop_url or f"https://en.wikipedia.org/wiki/{encoded}",
    }


# ---------------------------------------------------------------------------
# 13. GET /v1/sanctions-check?query=<address_or_name>
# ---------------------------------------------------------------------------

OFAC_SDN_URL = "https://sanctionslistservice.ofac.treas.gov/api/publicationpreview/exports/sdn.csv"
OFAC_CACHE_KEY = "ofac_sdn_index_v1"
OFAC_CACHE_TTL_S = 6 * 3600.0
EVM_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
CRYPTO_ADDR_IN_REMARKS_RE = re.compile(
    r"Digital Currency Address - ([A-Z0-9]+)\s+([A-Za-z0-9]{20,100})"
)


def validate_sanctions_query(query_raw: str | None) -> tuple[str, str]:
    if not query_raw or not query_raw.strip():
        raise ValueError("Query param 'query' is required")
    q = query_raw.strip()
    if len(q) < 3 or len(q) > 160:
        raise ValueError("Query param 'query' must be between 3 and 160 characters")
    if EVM_ADDR_RE.match(q):
        return q.lower(), "evm_address"
    if re.match(r"^[A-Za-z0-9]{26,64}$", q) and any(c.isdigit() for c in q):
        return q.lower(), "crypto_address"
    return q.lower(), "entity_name"


def _parse_ofac_csv(csv_text: str) -> dict[str, Any]:
    import csv as _csv
    import io as _io

    rows = list(_csv.reader(_io.StringIO(csv_text)))
    addr_index: dict[str, list[dict[str, Any]]] = {}
    entries: list[dict[str, Any]] = []
    for row in rows:
        if len(row) < 4:
            continue
        ent_num = row[0].strip()
        if not ent_num or ent_num == "-0-":
            continue
        name = row[1].strip()
        sdn_type = row[2].strip() if row[2].strip() != "-0-" else "entity"
        program = row[3].strip() if row[3].strip() != "-0-" else ""
        remarks = row[11].strip() if len(row) >= 12 and row[11].strip() != "-0-" else ""
        entry = {
            "entNum": ent_num,
            "name": name,
            "nameLower": name.lower(),
            "type": sdn_type,
            "program": program,
            "remarks": remarks[:400],
        }
        entries.append(entry)
        if remarks and "Digital Currency Address" in remarks:
            for asset, addr in CRYPTO_ADDR_IN_REMARKS_RE.findall(remarks):
                key = addr.lower()
                addr_index.setdefault(key, []).append(
                    {
                        "entNum": ent_num,
                        "name": name,
                        "type": sdn_type,
                        "program": program,
                        "asset": asset,
                        "matchedAddress": addr,
                    }
                )
    return {
        "fetchedAt": utc_now_iso(),
        "datasetRows": len(entries),
        "indexedCryptoAddresses": len(addr_index),
        "addrIndex": addr_index,
        "entries": entries,
    }


def _load_ofac_index(settings: Settings) -> dict[str, Any]:
    cached = _cache_get(OFAC_CACHE_KEY)
    if cached is not None:
        return cached
    req = urllib.request.Request(
        OFAC_SDN_URL,
        headers={"User-Agent": DEFAULT_USER_AGENT, "Accept": "text/csv,*/*"},
    )
    try:
        with urllib.request.urlopen(req, timeout=max(15.0, settings.http_timeout_s)) as resp:
            raw = resp.read(16 * 1024 * 1024)
    except urllib.error.HTTPError as exc:
        raise RpcError(f"OFAC SDN download returned HTTP {exc.code}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise RpcError(f"OFAC SDN download failed: {exc}") from exc
    index = _parse_ofac_csv(raw.decode("utf-8", errors="replace"))
    _cache_set(OFAC_CACHE_KEY, index, ttl_s=OFAC_CACHE_TTL_S)
    return index


def check_ofac_sanctions(query_raw: str | None, settings: Settings) -> dict[str, Any]:
    q_norm, q_type = validate_sanctions_query(query_raw)
    index = _load_ofac_index(settings)
    matches: list[dict[str, Any]] = []
    if q_type in ("evm_address", "crypto_address"):
        hits = index["addrIndex"].get(q_norm, [])
        matches = list(hits[:10])
    else:
        tokens = [t for t in re.split(r"[\s,]+", q_norm) if t]
        for ent in index["entries"]:
            nl = ent["nameLower"]
            if q_norm in nl or (len(tokens) >= 2 and all(t in nl for t in tokens)):
                matches.append(
                    {
                        "entNum": ent["entNum"],
                        "name": ent["name"],
                        "type": ent["type"],
                        "program": ent["program"],
                        "remarks": ent["remarks"],
                    }
                )
                if len(matches) >= 10:
                    break
    return {
        "source": "us_treasury_ofac_sdn",
        "listUpdatedCachedAt": index["fetchedAt"],
        "query": query_raw.strip() if query_raw else q_norm,
        "queryType": q_type,
        "sanctioned": len(matches) > 0,
        "matchCount": len(matches),
        "matches": matches,
        "datasetRows": index["datasetRows"],
        "indexedCryptoAddresses": index["indexedCryptoAddresses"],
        "note": "Screening matches official U.S. Treasury OFAC SDN CSV; not legal advice.",
    }


# ---------------------------------------------------------------------------
# 14. GET /v1/hyperliquid-indicators?coin=BTC&interval=1h
# ---------------------------------------------------------------------------

HYPERLIQUID_INFO_URL = "https://api.hyperliquid.xyz/info"
HL_COIN_RE = re.compile(r"^[A-Z0-9]{1,12}$")
HL_INTERVAL_MS: dict[str, int] = {
    "5m": 5 * 60 * 1000,
    "15m": 15 * 60 * 1000,
    "1h": 60 * 60 * 1000,
    "4h": 4 * 60 * 60 * 1000,
    "1d": 24 * 60 * 60 * 1000,
}


def validate_hyperliquid_params(coin_raw: str | None, interval_raw: str | None) -> tuple[str, str]:
    coin = (coin_raw or "BTC").strip().upper()
    if not HL_COIN_RE.match(coin):
        raise ValueError(f"Invalid Hyperliquid coin symbol: {coin!r}")
    interval = (interval_raw or "1h").strip().lower()
    if interval not in HL_INTERVAL_MS:
        allowed = ", ".join(HL_INTERVAL_MS.keys())
        raise ValueError(f"Query param 'interval' must be one of: {allowed}")
    return coin, interval


def _ema_series(values: list[float], period: int) -> list[float]:
    if not values:
        return []
    k = 2.0 / (period + 1)
    out = [values[0]]
    for val in values[1:]:
        out.append(val * k + out[-1] * (1.0 - k))
    return out


def _rsi_wilder(closes: list[float], period: int = 14) -> float | None:
    if len(closes) < period + 1:
        return None
    gains = []
    losses = []
    for i in range(1, period + 1):
        delta = closes[i] - closes[i - 1]
        gains.append(max(delta, 0.0))
        losses.append(max(-delta, 0.0))
    avg_gain = sum(gains) / period
    avg_loss = sum(losses) / period
    for i in range(period + 1, len(closes)):
        delta = closes[i] - closes[i - 1]
        gain = max(delta, 0.0)
        loss = max(-delta, 0.0)
        avg_gain = (avg_gain * (period - 1) + gain) / period
        avg_loss = (avg_loss * (period - 1) + loss) / period
    if avg_loss == 0.0:
        return 100.0 if avg_gain > 0.0 else 50.0
    rs = avg_gain / avg_loss
    return round(100.0 - (100.0 / (1.0 + rs)), 2)


def _atr_wilder(highs: list[float], lows: list[float], closes: list[float], period: int = 14) -> float | None:
    if len(closes) < period + 1:
        return None
    trs: list[float] = []
    for i in range(1, len(closes)):
        tr = max(
            highs[i] - lows[i],
            abs(highs[i] - closes[i - 1]),
            abs(lows[i] - closes[i - 1]),
        )
        trs.append(tr)
    atr = sum(trs[:period]) / period
    for tr in trs[period:]:
        atr = (atr * (period - 1) + tr) / period
    return round(atr, 6)


def compute_ta_indicators(coin: str, interval: str, candles: list[dict[str, Any]]) -> dict[str, Any]:
    if len(candles) < 26:
        raise RpcError(f"Insufficient candle history for {coin} ({interval}): got {len(candles)}")
    ordered = sorted(candles, key=lambda c: int(c.get("t", 0)))
    opens = [float(c["o"]) for c in ordered]
    highs = [float(c["h"]) for c in ordered]
    lows = [float(c["l"]) for c in ordered]
    closes = [float(c["c"]) for c in ordered]
    vols = [float(c.get("v", 0.0)) for c in ordered]

    last_close = closes[-1]
    prev_24 = closes[-25] if len(closes) >= 25 else opens[0]
    pct_change_24 = round(((last_close - prev_24) / prev_24) * 100.0, 2) if prev_24 else 0.0

    ema9 = round(_ema_series(closes, 9)[-1], 6)
    ema21 = round(_ema_series(closes, 21)[-1], 6)
    ema50 = round(_ema_series(closes, 50)[-1], 6) if len(closes) >= 50 else None
    ema12_s = _ema_series(closes, 12)
    ema26_s = _ema_series(closes, 26)
    macd_s = [a - b for a, b in zip(ema12_s, ema26_s)]
    macd_sig_s = _ema_series(macd_s, 9)
    macd_line = round(macd_s[-1], 6)
    macd_signal = round(macd_sig_s[-1], 6)
    macd_hist = round(macd_s[-1] - macd_sig_s[-1], 6)

    win20 = closes[-20:]
    sma20 = sum(win20) / 20.0
    variance = sum((x - sma20) ** 2 for x in win20) / 20.0
    std20 = variance ** 0.5
    bb_upper = round(sma20 + 2.0 * std20, 6)
    bb_lower = round(sma20 - 2.0 * std20, 6)

    rsi14 = _rsi_wilder(closes, 14)
    atr14 = _atr_wilder(highs, lows, closes, 14)

    # Simple deterministic trend signal
    score = 0
    if ema9 > ema21:
        score += 1
    else:
        score -= 1
    if macd_hist > 0:
        score += 1
    elif macd_hist < 0:
        score -= 1
    if rsi14 is not None:
        if rsi14 >= 55:
            score += 1
        elif rsi14 <= 45:
            score -= 1
    if score >= 2:
        signal = "bullish"
    elif score <= -2:
        signal = "bearish"
    else:
        signal = "neutral"

    return {
        "source": "hyperliquid_info_api",
        "fetchedAt": utc_now_iso(),
        "coin": coin,
        "interval": interval,
        "candlesAnalyzed": len(ordered),
        "lastClose": last_close,
        "lastOpen": opens[-1],
        "lastHigh": highs[-1],
        "lastLow": lows[-1],
        "lastVolume": round(vols[-1], 4),
        "changeOver24CandlesPct": pct_change_24,
        "indicators": {
            "rsi14": rsi14,
            "ema9": ema9,
            "ema21": ema21,
            "ema50": ema50,
            "sma20": round(sma20, 6),
            "macd": {"line": macd_line, "signal": macd_signal, "histogram": macd_hist},
            "bollingerBands20": {
                "upper": bb_upper,
                "middle": round(sma20, 6),
                "lower": bb_lower,
                "bandwidthPct": round(((bb_upper - bb_lower) / sma20) * 100.0, 2) if sma20 else 0.0,
            },
            "atr14": atr14,
        },
        "signal": signal,
    }


def get_hyperliquid_indicators(
    coin_raw: str | None,
    interval_raw: str | None,
    settings: Settings,
) -> dict[str, Any]:
    coin, interval = validate_hyperliquid_params(coin_raw, interval_raw)
    now_ms = int(time.time() * 1000)
    span_ms = HL_INTERVAL_MS[interval] * 100
    payload = {
        "type": "candleSnapshot",
        "req": {
            "coin": coin,
            "interval": interval,
            "startTime": now_ms - span_ms,
            "endTime": now_ms,
        },
    }
    req = urllib.request.Request(
        HYPERLIQUID_INFO_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": DEFAULT_USER_AGENT},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=settings.http_timeout_s) as resp:
            raw = resp.read(2 * 1024 * 1024)
    except urllib.error.HTTPError as exc:
        raise RpcError(f"Hyperliquid API returned HTTP {exc.code}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise RpcError(f"Hyperliquid API request failed: {exc}") from exc
    try:
        candles = json.loads(raw.decode("utf-8", errors="replace"))
    except ValueError as exc:
        raise RpcError("Hyperliquid API returned invalid JSON") from exc
    if not isinstance(candles, list):
        raise RpcError(f"Unexpected Hyperliquid response for {coin}")
    return compute_ta_indicators(coin, interval, candles)


