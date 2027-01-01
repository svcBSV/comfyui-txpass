"""Local ComfyUI HTTP routes for the TxpassConnectAgent panel.

Endpoints registered on PromptServer.instance.routes:
  - POST /txpass/connect  {product, profile, label}
  - POST /txpass/status   {product, profile}
  - POST /txpass/reset    {product, profile}
  - POST /txpass/products {}  (agent-ready products for the picker)

Security controls:
  - Accepts only same-origin application/json POST requests.
  - Validates product and profile with the existing slug validator.
  - Never accepts facilitator URL from the browser.
  - Never returns private keys, session tokens, membership records, or file paths.
"""

from __future__ import annotations

import asyncio
from typing import Any, Callable
from urllib.parse import urlsplit

import requests

from .errors import TxpassError
from .service import (
    connect_agent,
    get_status,
    list_agent_products,
    make_public_status,
    reset_connection,
)


def _normalize_origin_pair(scheme: str, host: str) -> tuple[str, str, int] | None:
    s = (scheme or "").strip().lower()
    if s not in ("http", "https"):
        return None
    parts = urlsplit(f"{s}://{host.strip()}")
    if not parts.hostname:
        return None
    try:
        port = parts.port
    except ValueError:
        return None
    if port is None:
        port = 443 if s == "https" else 80
    return (s, parts.hostname.lower(), port)


def _parse_origin_header(raw: str) -> tuple[str, str, int] | None:
    cleaned = (raw or "").strip()
    if not cleaned or cleaned.lower() == "null":
        return None
    parts = urlsplit(cleaned)
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        return None
    try:
        port = parts.port
    except ValueError:
        return None
    if port is None:
        port = 443 if parts.scheme.lower() == "https" else 80
    return (parts.scheme.lower(), parts.hostname.lower(), port)


def _check_same_origin(request: Any) -> str | None:
    """Return an error message if the request fails same-origin checks, else None."""
    sec_fetch_site = (request.headers.get("Sec-Fetch-Site") or "").strip().lower()
    if sec_fetch_site and sec_fetch_site not in ("same-origin", "none"):
        return "Cross-origin requests are not allowed."

    expected = _normalize_origin_pair(request.scheme, request.host)
    if expected is None:
        return "Could not determine request origin."

    origin_hdr = request.headers.get("Origin")
    if origin_hdr is not None:
        parsed = _parse_origin_header(origin_hdr)
        if parsed is None or parsed != expected:
            return "Cross-origin requests are not allowed."
        return None

    referer_hdr = request.headers.get("Referer")
    if referer_hdr is not None:
        parsed = _parse_origin_header(referer_hdr)
        if parsed is None or parsed != expected:
            return "Cross-origin requests are not allowed."
        return None

    return "Missing Origin header; same-origin requests only."


def _check_json_content_type(request: Any) -> str | None:
    ctype = (request.content_type or "").strip().lower()
    if ctype != "application/json":
        return "Content-Type must be application/json."
    return None


def _sanitize_error(exc: TxpassError) -> tuple[int, dict[str, Any]]:
    if exc.code == "invalid_input":
        return (400, make_public_status(state="error", message=exc.message))
    if exc.code == "unknown_product":
        return (404, make_public_status(state="error", message=exc.message))
    if exc.code == "key_corrupt":
        return (
            500,
            make_public_status(
                state="error",
                message="Saved agent key could not be read. Remove the corrupt key file to reset.",
            ),
        )
    return (400, make_public_status(state="error", message=exc.message))


def register_routes(
    routes: Any,
    *,
    http_session_factory: Callable[[], requests.Session] | None = None,
    now_fn: Callable[[], int] | None = None,
) -> None:
    """Register /txpass/connect, /txpass/status, /txpass/reset, and /txpass/products."""
    from aiohttp import web

    def _make_session() -> requests.Session | None:
        return http_session_factory() if http_session_factory is not None else None

    async def _parse_json_body(request: Any) -> tuple[dict[str, Any] | None, Any]:
        origin_err = _check_same_origin(request)
        if origin_err is not None:
            return (
                None,
                web.json_response(
                    make_public_status(state="error", message=origin_err),
                    status=403,
                ),
            )
        ctype_err = _check_json_content_type(request)
        if ctype_err is not None:
            return (
                None,
                web.json_response(
                    make_public_status(state="error", message=ctype_err),
                    status=415,
                ),
            )
        try:
            body = await request.json()
        except Exception:
            return (
                None,
                web.json_response(
                    make_public_status(state="error", message="Request body must be valid JSON."),
                    status=400,
                ),
            )
        if not isinstance(body, dict):
            return (
                None,
                web.json_response(
                    make_public_status(state="error", message="Request body must be a JSON object."),
                    status=400,
                ),
            )
        return (body, None)

    @routes.post("/txpass/connect")
    async def txpass_connect(request: Any) -> Any:
        body, err_resp = await _parse_json_body(request)
        if err_resp is not None:
            return err_resp
        assert body is not None
        product = str(body.get("product") or "")
        profile = str(body.get("profile") or "default")
        label = str(body.get("label") or "")
        try:
            res = await asyncio.to_thread(
                connect_agent,
                product,
                profile,
                label,
                http_session=_make_session(),
                now_fn=now_fn,
                log_pending=False,
                start_new_on_terminal=True,
            )
        except TxpassError as exc:
            status_code, payload = _sanitize_error(exc)
            return web.json_response(payload, status=status_code)
        return web.json_response(res.status, status=200)

    @routes.post("/txpass/status")
    async def txpass_status(request: Any) -> Any:
        body, err_resp = await _parse_json_body(request)
        if err_resp is not None:
            return err_resp
        assert body is not None
        product = str(body.get("product") or "")
        profile = str(body.get("profile") or "default")
        try:
            st = await asyncio.to_thread(
                get_status,
                product,
                profile,
                http_session=_make_session(),
                now_fn=now_fn,
            )
        except TxpassError as exc:
            status_code, payload = _sanitize_error(exc)
            return web.json_response(payload, status=status_code)
        return web.json_response(st, status=200)

    @routes.post("/txpass/reset")
    async def txpass_reset(request: Any) -> Any:
        body, err_resp = await _parse_json_body(request)
        if err_resp is not None:
            return err_resp
        assert body is not None
        product = str(body.get("product") or "")
        profile = str(body.get("profile") or "default")
        try:
            st = await asyncio.to_thread(
                reset_connection,
                product,
                profile,
                http_session=_make_session(),
            )
        except TxpassError as exc:
            status_code, payload = _sanitize_error(exc)
            return web.json_response(payload, status=status_code)
        return web.json_response(st, status=200)

    @routes.post("/txpass/products")
    async def txpass_products(request: Any) -> Any:
        _body, err_resp = await _parse_json_body(request)
        if err_resp is not None:
            return err_resp
        # The body is ignored: the facilitator address always comes from local config.
        try:
            result = await asyncio.to_thread(list_agent_products, http_session=_make_session())
        except Exception:
            result = {
                "products": [],
                "message": "Could not load the product list from Txpass. Type the product slug instead.",
            }
        return web.json_response(result, status=200)
