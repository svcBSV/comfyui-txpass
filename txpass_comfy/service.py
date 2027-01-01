"""Shared connection state machine for TxpassConnectAgent and local HTTP routes.

Both the ComfyUI node and the PromptServer routes call into this module so
pinned-identity checks, expiry, pending-request reuse, locking, and status
formatting behave identically in every path.
"""

from __future__ import annotations

import difflib
import json as _json
import os
import socket
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping
from urllib.parse import urlsplit

import requests
from cryptography.hazmat.primitives.asymmetric import ec

from .errors import TxpassError
from .signing import sign_agent_request_headers
from .storage import (
    STATE_FILENAME,
    load_existing_key,
    load_or_create_key,
    load_state,
    profile_dir,
    profile_lock,
    SLUG_RE,
    save_state,
    validate_slug,
)

DEFAULT_FACILITATOR_URL = "https://txpass.app"
DEFAULT_POLL_INTERVAL = 3
PRODUCTS_CACHE_TTL_SECONDS = 300

_PRODUCTS_CACHE_LOCK = threading.Lock()
_PRODUCTS_CACHE: dict[str, tuple[float, list[dict[str, Any]]]] = {}


def facilitator_url() -> str:
    override = os.environ.get("TXPASS_FACILITATOR_URL", "").strip()
    return (override or DEFAULT_FACILITATOR_URL).rstrip("/")


def default_label() -> str:
    try:
        host = socket.gethostname() or "workstation"
    except Exception:
        host = "workstation"
    return f"ComfyUI / {host}"[:48]


def validate_https_url(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    parts = urlsplit(cleaned)
    if parts.scheme.lower() != "https" or not parts.netloc:
        return None
    return cleaned


def extract_admission_id(membership: Mapping[str, Any], policy_id: str) -> str:
    """Read admission id from membership.admission.id with legacy fallbacks."""
    admission_obj = membership.get("admission")
    nested_id = admission_obj.get("id") if isinstance(admission_obj, Mapping) else None
    raw = nested_id or membership.get("admission_id") or membership.get("id") or policy_id
    return str(raw)


def parse_retry_after(headers: Mapping[str, str] | None) -> int | None:
    if not headers:
        return None
    for k, v in headers.items():
        if k.lower() == "retry-after":
            try:
                secs = int(str(v).strip())
                return max(1, secs)
            except (ValueError, TypeError):
                return None
    return None


def _parse_interval(value: Any, retry_after: int | None, fallback: int = DEFAULT_POLL_INTERVAL) -> int:
    base = fallback
    if isinstance(value, (int, float)) and value >= 1:
        base = int(value)
    if retry_after is not None and retry_after > base:
        return retry_after
    return max(1, base)


def make_public_status(
    *,
    state: str,
    message: str,
    approval_url: str | None = None,
    user_code: str | None = None,
    expires_at: int | None = None,
    interval: int | None = None,
    docs_url: str | None = None,
) -> dict[str, Any]:
    """Build the 7-field status dict safe to return to the ComfyUI frontend."""
    return {
        "state": str(state),
        "approval_url": validate_https_url(approval_url) if approval_url else None,
        "user_code": str(user_code) if user_code else None,
        "expires_at": int(expires_at) if isinstance(expires_at, (int, float)) else None,
        "interval": int(interval) if isinstance(interval, (int, float)) and interval >= 1 else None,
        "docs_url": validate_https_url(docs_url),
        "message": str(message),
    }


def _fetch_products_catalog(
    fac_url: str,
    http: requests.Session,
    *,
    use_cache: bool = True,
    now_mono: float | None = None,
) -> list[dict[str, Any]] | None:
    t = time.monotonic() if now_mono is None else now_mono
    if use_cache:
        with _PRODUCTS_CACHE_LOCK:
            cached = _PRODUCTS_CACHE.get(fac_url)
            if cached is not None and (t - cached[0]) < PRODUCTS_CACHE_TTL_SECONDS:
                return cached[1]
    try:
        resp = http.request(
            "GET",
            f"{fac_url}/v1/products",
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
    products_list = data.get("products") if isinstance(data, dict) else None
    if not isinstance(products_list, list):
        return None
    entries = [p for p in products_list if isinstance(p, dict)]
    with _PRODUCTS_CACHE_LOCK:
        _PRODUCTS_CACHE[fac_url] = (t, entries)
    return entries


MAX_PRODUCT_NAME_CHARS = 80


def _clean_display_name(value: Any, fallback: str) -> str:
    """Return a short, single-line display name safe to show in the panel."""
    if not isinstance(value, str):
        return fallback
    cleaned = " ".join("".join(ch if ch.isprintable() else " " for ch in value).split())
    if not cleaned:
        return fallback
    if len(cleaned) > MAX_PRODUCT_NAME_CHARS:
        cleaned = cleaned[: MAX_PRODUCT_NAME_CHARS - 1].rstrip() + "\u2026"
    return cleaned


def _allows_agents(entry: Mapping[str, Any]) -> bool:
    """True unless the product's policy disables agent sessions (allow_delegation=false)."""
    delegation = entry.get("delegation")
    if isinstance(delegation, Mapping) and delegation.get("allow_delegation") is False:
        return False
    return True


def agent_ready_products(entries: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Catalog entries an agent can connect to, as {slug, name}, sorted by name.

    A product is listed when its slug is valid for the node and it does not
    disable agent sessions. Products without recommended_scopes are kept:
    an empty list only means "no recommendation", and the connect request
    then asks for the product's full route scope.
    """
    out: dict[str, dict[str, str]] = {}
    for entry in entries:
        if not isinstance(entry, Mapping):
            continue
        slug = entry.get("product")
        if not isinstance(slug, str):
            continue
        slug = slug.strip()
        if not slug or not SLUG_RE.match(slug) or slug in out:
            continue
        if not _allows_agents(entry):
            continue
        out[slug] = {"slug": slug, "name": _clean_display_name(entry.get("name"), slug)}
    return sorted(out.values(), key=lambda p: (p["name"].casefold(), p["slug"]))


def list_agent_products(
    *,
    http_session: requests.Session | None = None,
) -> dict[str, Any]:
    """Product list for the Connect panel picker.

    Returns {"products": [{slug, name}], "message": str}. On a facilitator
    error the list is empty and the message tells the user to type the slug.
    """
    fac_url = facilitator_url()
    http = http_session if http_session is not None else requests.Session()
    entries = _fetch_products_catalog(fac_url, http, use_cache=True)
    if entries is None:
        return {
            "products": [],
            "message": "Could not load the product list from Txpass. Type the product slug instead.",
        }
    products = agent_ready_products(entries)
    if not products:
        return {
            "products": [],
            "message": "No products that accept agents are listed on Txpass right now. Type the product slug instead.",
        }
    return {"products": products, "message": ""}


def suggest_product(prod: str, entries: list[dict[str, Any]]) -> dict[str, str] | None:
    """Closest agent-ready product to a mistyped slug or name, or None."""
    query = (prod or "").strip().casefold()
    if not query:
        return None
    candidates = agent_ready_products(entries)
    if not candidates:
        return None

    # Prefix match first (e.g. "imprint" -> "imprintai-api"); ties go to the first name.
    if len(query) >= 3:
        prefix_hits = [
            c
            for c in candidates
            if c["slug"].casefold().startswith(query) or c["name"].casefold().startswith(query)
        ]
        if prefix_hits:
            return prefix_hits[0]

    best: dict[str, str] | None = None
    best_score = 0.0
    for c in candidates:
        for key in (c["slug"], c["name"]):
            score = difflib.SequenceMatcher(None, query, key.casefold()).ratio()
            if score > best_score:
                best_score = score
                best = c
    if best is not None and best_score >= 0.6:
        return best
    return None


def unknown_product_message(prod: str, entries: list[dict[str, Any]] | None) -> str:
    """Helpful unknown_product message, with a 'Did you mean' hint when close."""
    base = f"Product {prod!r} was not found on Txpass."
    suggestion = suggest_product(prod, entries or [])
    if suggestion is not None:
        label = suggestion["slug"]
        if suggestion["name"] != suggestion["slug"]:
            label = f"{suggestion['slug']} ({suggestion['name']})"
        return f"{base} Did you mean {label}? Pick it from the product list, or check the slug with the publisher."
    return f"{base} Pick a product from the product list, or check the slug with the publisher."


def clear_products_cache() -> None:
    """Clear the in-memory product catalog cache (for tests)."""
    with _PRODUCTS_CACHE_LOCK:
        _PRODUCTS_CACHE.clear()


def _resolve_docs_url(
    prod: str,
    state: Mapping[str, Any],
    *,
    fac_url: str,
    http: requests.Session,
    fetch_if_missing: bool = True,
) -> str | None:
    saved_docs = validate_https_url(state.get("docs_url"))
    if saved_docs:
        return saved_docs
    if not fetch_if_missing:
        return None
    entries = _fetch_products_catalog(fac_url, http, use_cache=True)
    if entries:
        entry = next((p for p in entries if p.get("product") == prod), None)
        if entry is not None:
            return validate_https_url(entry.get("docs_url"))
    return None


@dataclass
class ConnectResult:
    status: dict[str, Any]
    scope: list[dict[str, str]]
    api_origins: list[str]
    audience: str
    issuer: str | None
    policy_id: str | None
    private_key: ec.EllipticCurvePrivateKey | None
    state_dir: Path
    facilitator_url: str


def _poll_pending_request(
    *,
    prod: str,
    prof: str,
    directory: Path,
    state: dict[str, Any],
    pending: dict[str, Any],
    private_key: ec.EllipticCurvePrivateKey,
    fac_url: str,
    http: requests.Session,
    now: int,
    docs_url: str | None,
) -> tuple[ConnectResult | None, str]:
    """Poll a live pending request once.

    Returns (ConnectResult, outcome) where outcome is one of:
    'ready', 'pending', 'denied', 'expired', 'unreachable'.
    """
    req_id = str(pending["id"])
    audience = str(pending.get("audience") or fac_url)
    poll_path = f"/v1/connect/requests/{req_id}"
    headers = sign_agent_request_headers(
        private_key,
        method="GET",
        audience=audience,
        path_and_query=poll_path,
        timestamp=now,
    )
    try:
        resp = http.request(
            "GET",
            f"{fac_url}{poll_path}",
            headers=headers,
            timeout=15,
            allow_redirects=False,
        )
    except requests.RequestException:
        st = make_public_status(
            state="unreachable",
            docs_url=docs_url,
            message="Could not reach the Txpass facilitator to check approval status.",
        )
        return (
            ConnectResult(
                status=st,
                scope=[],
                api_origins=[],
                audience=audience,
                issuer=None,
                policy_id=None,
                private_key=private_key,
                state_dir=directory,
                facilitator_url=fac_url,
            ),
            "unreachable",
        )

    retry_after = parse_retry_after(resp.headers)
    saved_interval = pending.get("interval")
    fallback_interval = int(saved_interval) if isinstance(saved_interval, (int, float)) and saved_interval >= 1 else DEFAULT_POLL_INTERVAL

    if resp.status_code == 429:
        interval = _parse_interval(None, retry_after, fallback=max(fallback_interval, 10))
        approval_url = str(pending.get("approval_url", ""))
        user_code = str(pending.get("user_code", ""))
        expires_at = int(pending["expires_at"])
        st = make_public_status(
            state="pending",
            approval_url=approval_url,
            user_code=user_code,
            expires_at=expires_at,
            interval=interval,
            docs_url=docs_url,
            message=f"Approve this agent at {approval_url} (code {user_code}), then queue again.",
        )
        return (
            ConnectResult(
                status=st,
                scope=[],
                api_origins=[],
                audience=audience,
                issuer=None,
                policy_id=None,
                private_key=private_key,
                state_dir=directory,
                facilitator_url=fac_url,
            ),
            "pending",
        )

    if resp.status_code == 200:
        try:
            data = resp.json()
        except Exception:
            data = {}
        req_status = str(data.get("status", "pending"))
        interval = _parse_interval(data.get("interval"), retry_after, fallback=fallback_interval)

        if req_status == "approved" and isinstance(data.get("membership"), dict):
            mem = data["membership"]
            new_issuer = str(mem.get("issuer", "")).lower()
            pinned_issuer = state.get("pinned_issuer")
            if pinned_issuer and new_issuer and str(pinned_issuer).lower() != new_issuer:
                msg = (
                    "Refused approval from a different Txpass identity than the one pinned to this profile. "
                    "Click Reset to clear the pinned identity before connecting a different account."
                )
                state.pop("pending", None)
                state["last_outcome"] = "denied"
                state["last_message"] = msg
                save_state(directory, state)
                st = make_public_status(
                    state="denied",
                    docs_url=docs_url,
                    message=msg,
                )
                return (
                    ConnectResult(
                        status=st,
                        scope=[],
                        api_origins=[],
                        audience=audience,
                        issuer=None,
                        policy_id=None,
                        private_key=private_key,
                        state_dir=directory,
                        facilitator_url=fac_url,
                    ),
                    "pinned_mismatch",
                )

            policy_id = str(mem.get("policy_id") or mem.get("policy") or "")
            admission_id = extract_admission_id(mem, policy_id)
            scope = mem.get("scope") if isinstance(mem.get("scope"), list) else []
            api_origins = pending.get("api_origins") if isinstance(pending.get("api_origins"), list) else []
            state["pinned_issuer"] = new_issuer
            state["membership"] = {
                "issuer": new_issuer,
                "policy_id": policy_id,
                "admission_id": admission_id,
                "scope": scope,
                "expires_at": mem.get("expires_at"),
                "api_origins": api_origins,
                "audience": audience,
            }
            if docs_url:
                state["docs_url"] = docs_url
            state.pop("pending", None)
            state.pop("last_outcome", None)
            state.pop("last_message", None)
            save_state(directory, state)

            msg = f"Txpass approved and ready for {prod} (profile: {prof})."
            st = make_public_status(
                state="ready",
                expires_at=mem.get("expires_at"),
                docs_url=docs_url,
                message=msg,
            )
            return (
                ConnectResult(
                    status=st,
                    scope=scope,
                    api_origins=api_origins,
                    audience=audience,
                    issuer=new_issuer,
                    policy_id=policy_id,
                    private_key=private_key,
                    state_dir=directory,
                    facilitator_url=fac_url,
                ),
                "ready",
            )

        if req_status == "pending":
            approval_url = str(pending.get("approval_url", ""))
            user_code = str(pending.get("user_code", ""))
            expires_at = int(pending["expires_at"])
            if interval != fallback_interval:
                pending["interval"] = interval
                save_state(directory, state)
            msg = f"Approve this agent at {approval_url} (code {user_code}), then queue again."
            st = make_public_status(
                state="pending",
                approval_url=approval_url,
                user_code=user_code,
                expires_at=expires_at,
                interval=interval,
                docs_url=docs_url,
                message=msg,
            )
            return (
                ConnectResult(
                    status=st,
                    scope=[],
                    api_origins=[],
                    audience=audience,
                    issuer=None,
                    policy_id=None,
                    private_key=private_key,
                    state_dir=directory,
                    facilitator_url=fac_url,
                ),
                "pending",
            )

        if req_status in ("denied", "expired"):
            msg = (
                "Connect request was denied. Click Connect or queue again to start a new request."
                if req_status == "denied"
                else "Connect request expired. Click Connect or queue again to start a new request."
            )
            state.pop("pending", None)
            state["last_outcome"] = req_status
            state["last_message"] = msg
            save_state(directory, state)
            st = make_public_status(
                state=req_status,
                docs_url=docs_url,
                message=msg,
            )
            return (
                ConnectResult(
                    status=st,
                    scope=[],
                    api_origins=[],
                    audience=audience,
                    issuer=None,
                    policy_id=None,
                    private_key=private_key,
                    state_dir=directory,
                    facilitator_url=fac_url,
                ),
                req_status,
            )

    if resp.status_code in (404, 410):
        msg = "Connect request expired. Click Connect or queue again to start a new request."
        state.pop("pending", None)
        state["last_outcome"] = "expired"
        state["last_message"] = msg
        save_state(directory, state)
        st = make_public_status(
            state="expired",
            docs_url=docs_url,
            message=msg,
        )
        return (
            ConnectResult(
                status=st,
                scope=[],
                api_origins=[],
                audience=audience,
                issuer=None,
                policy_id=None,
                private_key=private_key,
                state_dir=directory,
                facilitator_url=fac_url,
            ),
            "expired",
        )

    st = make_public_status(
        state="unreachable",
        docs_url=docs_url,
        message=f"Could not check approval status (HTTP {resp.status_code}).",
    )
    return (
        ConnectResult(
            status=st,
            scope=[],
            api_origins=[],
            audience=audience,
            issuer=None,
            policy_id=None,
            private_key=private_key,
            state_dir=directory,
            facilitator_url=fac_url,
        ),
        "unreachable",
    )


def get_status(
    product: str,
    profile: str = "default",
    *,
    http_session: requests.Session | None = None,
    now_fn: Callable[[], int] | None = None,
    fetch_docs: bool = True,
) -> dict[str, Any]:
    """Read saved status; if a pending request is live, poll Txpass once.

    Never mints a session.
    """
    prod = validate_slug(product, "product")
    prof = validate_slug(profile or "default", "profile")
    fac_url = facilitator_url()
    http = http_session if http_session is not None else requests.Session()
    now = (now_fn if now_fn is not None else (lambda: int(time.time())))()
    directory = profile_dir(prod, prof)

    with profile_lock(directory, create_dir=False):
        state = load_state(directory)
        docs_url = _resolve_docs_url(
            prod, state, fac_url=fac_url, http=http, fetch_if_missing=fetch_docs
        )

        # 1. Saved membership -> ready (never mints a session).
        membership = state.get("membership")
        if isinstance(membership, dict) and membership.get("policy_id") and membership.get("issuer"):
            return make_public_status(
                state="ready",
                expires_at=membership.get("expires_at"),
                docs_url=docs_url,
                message=f"Txpass connected for {prod} (profile: {prof}).",
            )

        # 2. Pending request?
        pending = state.get("pending")
        if isinstance(pending, dict) and pending.get("id"):
            expires_at = pending.get("expires_at")
            if isinstance(expires_at, (int, float)) and int(expires_at) > now:
                private_key = load_existing_key(directory)
                if private_key is None:
                    state.pop("pending", None)
                    save_state(directory, state)
                    return make_public_status(
                        state="not_connected",
                        docs_url=docs_url,
                        message="Not connected.",
                    )
                res, _ = _poll_pending_request(
                    prod=prod,
                    prof=prof,
                    directory=directory,
                    state=state,
                    pending=pending,
                    private_key=private_key,
                    fac_url=fac_url,
                    http=http,
                    now=now,
                    docs_url=docs_url,
                )
                assert res is not None
                return res.status
            # Pending request already expired locally.
            msg = "Connect request expired. Click Connect to start a new request."
            state.pop("pending", None)
            state["last_outcome"] = "expired"
            state["last_message"] = msg
            save_state(directory, state)
            return make_public_status(
                state="expired",
                docs_url=docs_url,
                message=msg,
            )

        # 3. Last terminal outcome or not connected.
        last_outcome = state.get("last_outcome")
        if last_outcome == "removed":
            return make_public_status(
                state="removed",
                docs_url=docs_url,
                message="Removed in Txpass. Click Connect to reconnect.",
            )
        if last_outcome == "denied":
            return make_public_status(
                state="denied",
                docs_url=docs_url,
                message=str(state.get("last_message") or "Connect request was denied."),
            )
        if last_outcome == "expired":
            return make_public_status(
                state="expired",
                docs_url=docs_url,
                message=str(state.get("last_message") or "Connect request expired."),
            )

        return make_public_status(
            state="not_connected",
            docs_url=docs_url,
            message="Not connected.",
        )


def connect_agent(
    product: str,
    profile: str = "default",
    label: str = "",
    *,
    http_session: requests.Session | None = None,
    now_fn: Callable[[], int] | None = None,
    log_pending: bool = False,
    start_new_on_terminal: bool = False,
) -> ConnectResult:
    """Shared state + connect flow used by both TxpassConnectAgent and POST /txpass/connect."""
    prod = validate_slug(product, "product")
    prof = validate_slug(profile or "default", "profile")
    display_label = (label or "").strip() or default_label()
    fac_url = facilitator_url()
    http = http_session if http_session is not None else requests.Session()
    now = (now_fn if now_fn is not None else (lambda: int(time.time())))()
    directory = profile_dir(prod, prof)

    with profile_lock(directory, create_dir=True):
        private_key = load_or_create_key(directory)
        state = load_state(directory)
        docs_url = validate_https_url(state.get("docs_url"))

        # 1. Already approved?
        membership = state.get("membership")
        if isinstance(membership, dict) and membership.get("policy_id") and membership.get("issuer"):
            scope = membership.get("scope") if isinstance(membership.get("scope"), list) else []
            api_origins = membership.get("api_origins") if isinstance(membership.get("api_origins"), list) else []
            audience = str(membership.get("audience") or fac_url)
            msg = f"Txpass connected for {prod} (profile: {prof})."
            st = make_public_status(
                state="ready",
                expires_at=membership.get("expires_at"),
                docs_url=docs_url,
                message=msg,
            )
            return ConnectResult(
                status=st,
                scope=scope,
                api_origins=api_origins,
                audience=audience,
                issuer=str(membership["issuer"]),
                policy_id=str(membership["policy_id"]),
                private_key=private_key,
                state_dir=directory,
                facilitator_url=fac_url,
            )

        # 2. Existing pending request (not expired)? Poll once.
        pending = state.get("pending")
        if (
            isinstance(pending, dict)
            and pending.get("id")
            and isinstance(pending.get("expires_at"), (int, float))
            and int(pending["expires_at"]) > now
        ):
            res, outcome = _poll_pending_request(
                prod=prod,
                prof=prof,
                directory=directory,
                state=state,
                pending=pending,
                private_key=private_key,
                fac_url=fac_url,
                http=http,
                now=now,
                docs_url=docs_url,
            )
            assert res is not None
            if outcome == "pending" and log_pending:
                print(f"[Txpass] {res.status['message']}")
            if outcome in ("ready", "pending", "unreachable", "pinned_mismatch") or not start_new_on_terminal:
                return res
            # If user explicitly clicked Connect and the previous pending request
            # had already been denied/expired on the server, fall through to start a new one.

        # If a saved pending request already expired locally:
        if isinstance(pending, dict) and pending.get("id"):
            state.pop("pending", None)
            state["last_outcome"] = "expired"
            state["last_message"] = "Connect request expired. Queue again to start a new request."
            save_state(directory, state)
            if not start_new_on_terminal:
                st = make_public_status(
                    state="expired",
                    docs_url=docs_url,
                    message=state["last_message"],
                )
                return ConnectResult(
                    status=st,
                    scope=[],
                    api_origins=[],
                    audience=fac_url,
                    issuer=None,
                    policy_id=None,
                    private_key=private_key,
                    state_dir=directory,
                    facilitator_url=fac_url,
                )

        # 3. No active membership or live pending request: fetch protocol + product info and start one.
        try:
            proto_resp = http.request(
                "GET", f"{fac_url}/v1/protocol", timeout=15, allow_redirects=False
            )
            prods_resp = http.request(
                "GET", f"{fac_url}/v1/products", timeout=15, allow_redirects=False
            )
        except requests.RequestException:
            st = make_public_status(
                state="unreachable",
                docs_url=docs_url,
                message="Could not reach the Txpass facilitator.",
            )
            return ConnectResult(
                status=st,
                scope=[],
                api_origins=[],
                audience=fac_url,
                issuer=None,
                policy_id=None,
                private_key=private_key,
                state_dir=directory,
                facilitator_url=fac_url,
            )

        if proto_resp.status_code != 200 or prods_resp.status_code != 200:
            st = make_public_status(
                state="unreachable",
                docs_url=docs_url,
                message="Txpass facilitator returned an unexpected discovery response.",
            )
            return ConnectResult(
                status=st,
                scope=[],
                api_origins=[],
                audience=fac_url,
                issuer=None,
                policy_id=None,
                private_key=private_key,
                state_dir=directory,
                facilitator_url=fac_url,
            )

        proto_data = proto_resp.json()
        audience = str((proto_data.get("delegation") or {}).get("audience") or fac_url)
        products_list = prods_resp.json().get("products") or []
        entries = [p for p in products_list if isinstance(p, dict)]
        with _PRODUCTS_CACHE_LOCK:
            _PRODUCTS_CACHE[fac_url] = (time.monotonic(), entries)

        entry = next((p for p in entries if p.get("product") == prod), None)
        if entry is None:
            raise TxpassError(
                "unknown_product",
                unknown_product_message(prod, entries),
            )

        recommended_scopes = entry.get("recommended_scopes") or []
        api_origins = entry.get("api_origins") or []
        entry_docs_url = validate_https_url(entry.get("docs_url"))
        if entry_docs_url:
            docs_url = entry_docs_url
            state["docs_url"] = entry_docs_url

        req_body: dict[str, Any] = {"product": prod, "label": display_label}
        if recommended_scopes:
            req_body["scopes"] = recommended_scopes
        raw_body = _json.dumps(req_body, separators=(",", ":")).encode("utf-8")
        headers = sign_agent_request_headers(
            private_key,
            method="POST",
            audience=audience,
            path_and_query="/v1/connect/requests",
            raw_body=raw_body,
            timestamp=now,
        )
        headers["Content-Type"] = "application/json"

        try:
            cr_resp = http.request(
                "POST",
                f"{fac_url}/v1/connect/requests",
                headers=headers,
                data=raw_body,
                timeout=15,
                allow_redirects=False,
            )
        except requests.RequestException:
            st = make_public_status(
                state="unreachable",
                docs_url=docs_url,
                message="Could not reach the Txpass facilitator to start a connect request.",
            )
            return ConnectResult(
                status=st,
                scope=[],
                api_origins=[],
                audience=audience,
                issuer=None,
                policy_id=None,
                private_key=private_key,
                state_dir=directory,
                facilitator_url=fac_url,
            )

        if cr_resp.status_code not in (200, 201):
            st = make_public_status(
                state="unreachable",
                docs_url=docs_url,
                message=f"Facilitator refused connect request (HTTP {cr_resp.status_code}).",
            )
            return ConnectResult(
                status=st,
                scope=[],
                api_origins=[],
                audience=audience,
                issuer=None,
                policy_id=None,
                private_key=private_key,
                state_dir=directory,
                facilitator_url=fac_url,
            )

        cr = cr_resp.json()
        approval_url = str(cr.get("verification_uri_complete") or cr.get("verification_uri") or "")
        user_code = str(cr.get("user_code") or "")
        expires_at = int(cr.get("expires_at") or (now + 900))
        retry_after = parse_retry_after(cr_resp.headers)
        interval = _parse_interval(cr.get("interval"), retry_after, fallback=DEFAULT_POLL_INTERVAL)

        state["pending"] = {
            "id": str(cr["id"]),
            "approval_url": approval_url,
            "user_code": user_code,
            "expires_at": expires_at,
            "interval": interval,
            "audience": audience,
            "api_origins": api_origins,
        }
        state.pop("last_outcome", None)
        state.pop("last_message", None)
        save_state(directory, state)

        msg = f"Approve this agent at {approval_url} (code {user_code}), then queue again."
        if log_pending:
            print(f"[Txpass] {msg}")
        st = make_public_status(
            state="pending",
            approval_url=approval_url,
            user_code=user_code,
            expires_at=expires_at,
            interval=interval,
            docs_url=docs_url,
            message=msg,
        )
        return ConnectResult(
            status=st,
            scope=[],
            api_origins=api_origins,
            audience=audience,
            issuer=None,
            policy_id=None,
            private_key=private_key,
            state_dir=directory,
            facilitator_url=fac_url,
        )


def reset_connection(
    product: str,
    profile: str = "default",
    *,
    http_session: requests.Session | None = None,
    fetch_docs: bool = True,
) -> dict[str, Any]:
    """Forget membership, pending request, and pinned identity on this machine.

    Keeps agent-key.pem intact. Does not remove the agent in Txpass.
    """
    prod = validate_slug(product, "product")
    prof = validate_slug(profile or "default", "profile")
    fac_url = facilitator_url()
    http = http_session if http_session is not None else requests.Session()
    directory = profile_dir(prod, prof)

    with profile_lock(directory, create_dir=False):
        state = load_state(directory)
        docs_url = _resolve_docs_url(
            prod, state, fac_url=fac_url, http=http, fetch_if_missing=fetch_docs
        )
        for key in ("membership", "pending", "pinned_issuer", "last_outcome", "last_message"):
            state.pop(key, None)
        if directory.exists() and (directory / STATE_FILENAME).exists():
            save_state(directory, state)

        return make_public_status(
            state="not_connected",
            docs_url=docs_url,
            message="Connection cleared on this machine. This does not remove the agent in Txpass.",
        )
