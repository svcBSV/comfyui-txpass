"""TxpassConnection implementation (spec 2.4 and 2.5)."""

from __future__ import annotations

import json as _json
import time
from pathlib import Path
from typing import Any, Callable, Mapping
from urllib.parse import urlsplit

import requests
from cryptography.hazmat.primitives.asymmetric import ec

from .errors import TxpassError, TxpassResponse
from .signing import sign_agent_request_headers
from .storage import load_state, profile_lock, save_state

WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
STRIPPED_HEADERS = frozenset({"authorization", "cookie", "x-api-key"})
SESSION_REFRESH_MARGIN_SECONDS = 30
# Support binary responses up to at least 64 MiB without truncating (cap at 128 MiB).
MAX_RESPONSE_BYTES = 128 * 1024 * 1024
RESPONSE_CHUNK_BYTES = 256 * 1024


def _normalize_origin(origin: str) -> str | None:
    parts = urlsplit((origin or '').strip())
    if parts.scheme.lower() != 'https' or not parts.netloc:
        return None
    if parts.path not in ('', '/') or parts.query or parts.fragment:
        return None
    return f'https://{parts.netloc.lower()}'


def _match_path_pattern(pattern: str, path: str) -> bool:
    clean_path = urlsplit(path).path
    if not clean_path.startswith('/'):
        clean_path = '/' + clean_path
    pat_segs = [s for s in pattern.strip('/').split('/') if s != '']
    path_segs = [s for s in clean_path.strip('/').split('/') if s != '']
    if len(pat_segs) != len(path_segs):
        return False
    for pat, actual in zip(pat_segs, path_segs):
        if pat.startswith(':'):
            if not actual:
                return False
            continue
        if pat != actual:
            return False
    return True


def _read_bounded_content(resp: requests.Response, max_bytes: int = MAX_RESPONSE_BYTES) -> bytes:
    chunks: list[bytes] = []
    total = 0
    for chunk in resp.iter_content(chunk_size=RESPONSE_CHUNK_BYTES):
        if not chunk:
            continue
        total += len(chunk)
        if total > max_bytes:
            resp.close()
            raise TxpassError(
                "response_too_large",
                f"Response exceeded the maximum supported size ({max_bytes} bytes).",
            )
        chunks.append(chunk)
    return b"".join(chunks)


class TxpassConnection:
    """In-memory connection object passed between ComfyUI nodes (version 1).

    Secrets (private key and session token) are held only in private closures
    and are never exposed through attributes, repr, logs, or errors.
    """

    __slots__ = ("version", "product", "_ops")

    def __init__(
        self,
        *,
        product: str,
        status_info: dict[str, Any],
        scope: list[dict[str, str]],
        api_origins: list[str],
        facilitator_url: str,
        audience: str,
        private_key: ec.EllipticCurvePrivateKey | None,
        issuer: str | None,
        policy_id: str | None,
        state_dir: Path | None,
        http_session: requests.Session | None = None,
        now_fn: Callable[[], int] | None = None,
    ) -> None:
        self.version: int = 1
        self.product: str = str(product)

        # Closure-confined mutable state and secrets (never exposed on self).
        _key = private_key
        _token: str | None = None
        _token_expires_at: int = 0
        _status: dict[str, Any] = {
            "state": str(status_info.get("state", "unreachable")),
            "approval_url": status_info.get("approval_url"),
            "user_code": status_info.get("user_code"),
            "expires_at": status_info.get("expires_at"),
            "message": str(status_info.get("message", "")),
        }
        _scope: list[tuple[str, str]] = [
            (str(s["method"]).upper(), str(s["pathPattern"]))
            for s in scope
            if isinstance(s, Mapping) and s.get("method") and s.get("pathPattern")
        ]
        _origins: frozenset[str] = frozenset(
            o for o in (_normalize_origin(x) for x in api_origins) if o is not None
        )
        _fac_url = facilitator_url.rstrip("/")
        _audience = audience
        _issuer = issuer
        _policy_id = policy_id
        _state_dir = state_dir
        _http = http_session if http_session is not None else requests.Session()
        _now = now_fn if now_fn is not None else (lambda: int(time.time()))

        def _mark_removed(reason: str) -> None:
            nonlocal _token, _token_expires_at
            _token = None
            _token_expires_at = 0
            _status["state"] = "removed"
            _status["approval_url"] = None
            _status["user_code"] = None
            _status["expires_at"] = None
            _status["message"] = reason
            if _state_dir is not None:
                with profile_lock(_state_dir, create_dir=True):
                    saved = load_state(_state_dir)
                    saved.pop("membership", None)
                    saved.pop("pending", None)
                    saved["last_outcome"] = "removed"
                    save_state(_state_dir, saved)

        def _get_status() -> dict[str, Any]:
            return dict(_status)

        def _allows(method: str, path: str) -> bool:
            if _status["state"] != "ready":
                return False
            m = (method or '').upper()
            return any(
                sm == m and _match_path_pattern(pat, path) for sm, pat in _scope
            )

        def _mint_session() -> str:
            nonlocal _token, _token_expires_at
            if _key is None or not _policy_id or not _issuer:
                raise TxpassError("not_ready", "Agent connection is not ready.")
            payload = {
                "product": self.product,
                "policy": _policy_id,
                "issuer": _issuer,
            }
            raw_body = _json.dumps(payload, separators=(",", ":")).encode("utf-8")
            headers = sign_agent_request_headers(
                _key,
                method="POST",
                audience=_audience,
                path_and_query="/v1/session",
                raw_body=raw_body,
                timestamp=_now(),
            )
            headers["Content-Type"] = "application/json"
            try:
                resp = _http.request(
                    "POST",
                    f"{_fac_url}/v1/session",
                    headers=headers,
                    data=raw_body,
                    timeout=15,
                    allow_redirects=False,
                )
            except requests.RequestException as exc:
                raise TxpassError(
                    "facilitator_unreachable",
                    "Could not reach the Txpass facilitator to mint a session.",
                ) from exc

            body_json: dict[str, Any] = {}
            try:
                parsed = resp.json()
                if isinstance(parsed, dict):
                    body_json = parsed
            except Exception:
                pass

            if resp.status_code != 200:
                err_code = str(body_json.get("error", ""))
                err_msg = str(body_json.get("message", "Could not mint a Txpass session."))
                if err_code in ("agent_removed", "policy_revoked", "agent_not_admitted"):
                    _mark_removed(
                        "This agent was removed or its policy was revoked in Txpass. Queue again to reconnect."
                    )
                    raise TxpassError("agent_removed", _status["message"])
                raise TxpassError(err_code or "session_mint_failed", err_msg)

            access_token = body_json.get("access_token")
            expires_at = body_json.get("expires_at")
            if not isinstance(access_token, str) or not access_token:
                raise TxpassError("session_mint_failed", "Facilitator returned no session token.")
            _token = access_token
            _token_expires_at = (
                int(expires_at) if isinstance(expires_at, (int, float)) else _now() + 900
            )
            return _token

        def _ensure_token(*, force_refresh: bool = False) -> str:
            if (
                not force_refresh
                and _token is not None
                and _now() < (_token_expires_at - SESSION_REFRESH_MARGIN_SECONDS)
            ):
                return _token
            return _mint_session()

        def _introspect_token(tok: str) -> bool | None:
            """Return True if active, False if inactive, None if facilitator unreachable."""
            try:
                resp = _http.request(
                    "POST",
                    f"{_fac_url}/v1/session/introspect",
                    json={"token": tok},
                    timeout=10,
                    allow_redirects=False,
                )
            except requests.RequestException:
                return None
            if resp.status_code != 200:
                return None
            try:
                data = resp.json()
            except Exception:
                return None
            if isinstance(data, dict) and isinstance(data.get("active"), bool):
                return bool(data["active"])
            return None

        def _request(
            method: str,
            url: str,
            *,
            headers: Mapping[str, str] | None = None,
            json: Any = None,
            data: Any = None,
            files: Any = None,
            timeout: float = 30,
        ) -> TxpassResponse:
            if _status["state"] == "removed":
                raise TxpassError("agent_removed", _status["message"] or "Agent was removed.")
            if _status["state"] != "ready":
                raise TxpassError("not_ready", _status["message"] or "Connection is not ready.")

            m = (method or '').upper()
            parts = urlsplit(url)
            if parts.scheme.lower() != 'https' or not parts.netloc:
                raise TxpassError(
                    "origin_not_allowed",
                    "Requests must use HTTPS to an allowed API origin.",
                )
            origin = f'https://{parts.netloc.lower()}'
            if origin not in _origins:
                raise TxpassError(
                    "origin_not_allowed",
                    f"Origin {origin} is not in this product's registered api_origins.",
                )
            req_path = parts.path or '/'
            if not _allows(m, req_path):
                raise TxpassError(
                    "scope_denied",
                    f"Route {m} {req_path} is not in this agent's granted scope.",
                )

            tok = _ensure_token()
            if m in WRITE_METHODS:
                active = _introspect_token(tok)
                if active is not True:
                    # Spec 2.5: if inactive or cannot be checked, mint a fresh session or fail.
                    tok = _ensure_token(force_refresh=True)
                    active_after = _introspect_token(tok)
                    if active_after is not True:
                        raise TxpassError(
                            "facilitator_unreachable" if active_after is None else "agent_removed",
                            "Could not confirm an active Txpass session before writing.",
                        )

            # Strip caller-supplied Authorization, Cookie, X-API-Key and inject Bearer token.
            out_headers: dict[str, str] = {}
            if headers:
                for k, v in headers.items():
                    if str(k).lower() in STRIPPED_HEADERS:
                        continue
                    out_headers[str(k)] = str(v)
            out_headers["Authorization"] = f"Bearer {tok}"

            try:
                resp = _http.request(
                    m,
                    url,
                    headers=out_headers,
                    json=json,
                    data=data,
                    files=files,
                    timeout=timeout,
                    allow_redirects=False,
                    stream=True,
                )
            except requests.RequestException as exc:
                # Spec 2.5: never retry a write after timeout or network/server error.
                raise TxpassError(
                    "request_failed",
                    f"API request failed: {exc.__class__.__name__}.",
                ) from None

            try:
                content = _read_bounded_content(resp)
                resp_headers = dict(resp.headers.items())
                status_code = resp.status_code
            finally:
                resp.close()

            return TxpassResponse(
                status_code=status_code,
                headers=resp_headers,
                content=content,
            )

        self._ops = (_get_status, _allows, _request)

    def status(self) -> dict[str, Any]:
        return self._ops[0]()

    def allows(self, method: str, path: str) -> bool:
        return self._ops[1](method, path)

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        json: Any = None,
        data: Any = None,
        files: Any = None,
        timeout: float = 30,
    ) -> TxpassResponse:
        return self._ops[2](
            method,
            url,
            headers=headers,
            json=json,
            data=data,
            files=files,
            timeout=timeout,
        )

    def __repr__(self) -> str:
        st = self.status().get("state", "unknown")
        return f"<TxpassConnection version={self.version} product={self.product!r} state={st!r}>"
