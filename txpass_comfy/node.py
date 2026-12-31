"""ComfyUI node: TxpassConnectAgent ("Txpass – Connect Agent")."""

from __future__ import annotations

import json as _json
import os
import socket
import time
from typing import Any, Callable

import requests

from .connection import TxpassConnection
from .errors import TxpassError
from .signing import sign_agent_request_headers
from .storage import (
    load_or_create_key,
    load_state,
    profile_dir,
    save_state,
    validate_slug,
)

DEFAULT_FACILITATOR_URL = "https://txpass.app"


def _facilitator_url() -> str:
    override = os.environ.get("TXPASS_FACILITATOR_URL", "").strip()
    return (override or DEFAULT_FACILITATOR_URL).rstrip("/")


def _default_label() -> str:
    try:
        host = socket.gethostname() or 'workstation'
    except Exception:
        host = 'workstation'
    return f"ComfyUI / {host}"[:48]


class TxpassConnectAgent:
    """Connect this ComfyUI machine to a Txpass-enabled product without API keys."""

    CATEGORY = "Txpass"
    RETURN_TYPES = ("TXPASS_CONNECTION", "STRING")
    RETURN_NAMES = ("connection", "status")
    FUNCTION = "connect"

    @classmethod
    def INPUT_TYPES(cls) -> dict[str, Any]:
        return {
            "required": {
                "product": ("STRING", {"default": "", "multiline": False}),
            },
            "optional": {
                "profile": ("STRING", {"default": "default", "multiline": False}),
                "label": ("STRING", {"default": "", "multiline": False}),
            },
        }

    @classmethod
    def IS_CHANGED(
        cls,
        product: str,
        profile: str = "default",
        label: str = "",
    ) -> str | float:
        try:
            directory = profile_dir(product, profile)
        except TxpassError:
            return float("nan")
        state = load_state(directory)
        membership = state.get("membership")
        if isinstance(membership, dict) and membership.get("admission_id"):
            return f"ready:{product.strip()}:{(profile or 'default').strip()}:{membership['admission_id']}"
        return float("nan")

    def connect(
        self,
        product: str,
        profile: str = "default",
        label: str = "",
        *,
        _http_session: requests.Session | None = None,
        _now_fn: Callable[[], int] | None = None,
    ) -> tuple[TxpassConnection, str]:
        prod = validate_slug(product, 'product')
        prof = validate_slug(profile or 'default', 'profile')
        display_label = (label or '').strip() or _default_label()
        fac_url = _facilitator_url()
        http = _http_session if _http_session is not None else requests.Session()
        now_fn = _now_fn if _now_fn is not None else (lambda: int(time.time()))
        now = now_fn()

        directory = profile_dir(prod, prof)
        private_key = load_or_create_key(directory)
        state = load_state(directory)

        def make_conn(
            status_info: dict[str, Any],
            *,
            scope: list[dict[str, str]] | None = None,
            api_origins: list[str] | None = None,
            audience: str | None = None,
            issuer: str | None = None,
            policy_id: str | None = None,
        ) -> tuple[TxpassConnection, str]:
            conn = TxpassConnection(
                product=prod,
                status_info=status_info,
                scope=scope or [],
                api_origins=api_origins or [],
                facilitator_url=fac_url,
                audience=audience or fac_url,
                private_key=private_key,
                issuer=issuer,
                policy_id=policy_id,
                state_dir=directory,
                http_session=http,
                now_fn=now_fn,
            )
            return (conn, str(status_info.get("message", "")))

        # 1. Already approved?
        membership = state.get("membership")
        if isinstance(membership, dict) and membership.get("policy_id") and membership.get("issuer"):
            scope = membership.get("scope") if isinstance(membership.get("scope"), list) else []
            api_origins = membership.get("api_origins") if isinstance(membership.get("api_origins"), list) else []
            audience = str(membership.get("audience") or fac_url)
            msg = f"Txpass connected for {prod} (profile: {prof})."
            return make_conn(
                {
                    "state": "ready",
                    "approval_url": None,
                    "user_code": None,
                    "expires_at": membership.get("expires_at"),
                    "message": msg,
                },
                scope=scope,
                api_origins=api_origins,
                audience=audience,
                issuer=str(membership["issuer"]),
                policy_id=str(membership["policy_id"]),
            )

        # 2. Existing pending request (not expired)? Poll once.
        pending = state.get("pending")
        if (
            isinstance(pending, dict)
            and pending.get("id")
            and isinstance(pending.get("expires_at"), (int, float))
            and int(pending["expires_at"]) > now
        ):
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
                return make_conn(
                    {
                        "state": "unreachable",
                        "approval_url": None,
                        "user_code": None,
                        "expires_at": None,
                        "message": "Could not reach the Txpass facilitator to check approval status.",
                    }
                )

            if resp.status_code == 200:
                data = resp.json()
                st = str(data.get("status", "pending"))
                if st == "approved" and isinstance(data.get("membership"), dict):
                    mem = data["membership"]
                    new_issuer = str(mem.get("issuer", "")).lower()
                    pinned_issuer = state.get("pinned_issuer")
                    if pinned_issuer and new_issuer and str(pinned_issuer).lower() != new_issuer:
                        state.pop("pending", None)
                        state["last_outcome"] = "denied"
                        save_state(directory, state)
                        msg = (
                            "Refused approval from a different Txpass identity than the one pinned to this profile. "
                            f"Delete {directory} to reset before connecting a different account."
                        )
                        return make_conn(
                            {
                                "state": "denied",
                                "approval_url": None,
                                "user_code": None,
                                "expires_at": None,
                                "message": msg,
                            }
                        )
                    policy_id = str(mem.get("policy_id") or mem.get("policy") or "")
                    admission_id = str(mem.get("admission_id") or mem.get("id") or policy_id)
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
                    state.pop("pending", None)
                    state.pop("last_outcome", None)
                    save_state(directory, state)
                    msg = f"Txpass approved and ready for {prod} (profile: {prof})."
                    return make_conn(
                        {
                            "state": "ready",
                            "approval_url": None,
                            "user_code": None,
                            "expires_at": mem.get("expires_at"),
                            "message": msg,
                        },
                        scope=scope,
                        api_origins=api_origins,
                        audience=audience,
                        issuer=new_issuer,
                        policy_id=policy_id,
                    )
                if st == "pending":
                    approval_url = str(pending.get("approval_url", ""))
                    user_code = str(pending.get("user_code", ""))
                    expires_at = int(pending["expires_at"])
                    msg = f"Approve this agent at {approval_url} (code {user_code}), then queue again."
                    print(f"[Txpass] {msg}")
                    return make_conn(
                        {
                            "state": "pending",
                            "approval_url": approval_url,
                            "user_code": user_code,
                            "expires_at": expires_at,
                            "message": msg,
                        }
                    )
                if st in ("denied", "expired"):
                    state.pop("pending", None)
                    state["last_outcome"] = st
                    save_state(directory, state)
                    msg = (
                        "Connect request was denied. Queue again to start a new request."
                        if st == "denied"
                        else "Connect request expired. Queue again to start a new request."
                    )
                    return make_conn(
                        {
                            "state": st,
                            "approval_url": None,
                            "user_code": None,
                            "expires_at": None,
                            "message": msg,
                        }
                    )
            elif resp.status_code in (404, 410):
                state.pop("pending", None)
                state["last_outcome"] = "expired"
                save_state(directory, state)
                return make_conn(
                    {
                        "state": "expired",
                        "approval_url": None,
                        "user_code": None,
                        "expires_at": None,
                        "message": "Connect request expired. Queue again to start a new request.",
                    }
                )

        # If a saved pending request already expired locally, report expired once and clear it.
        if isinstance(pending, dict) and pending.get('id'):
            state.pop("pending", None)
            state["last_outcome"] = "expired"
            save_state(directory, state)
            return make_conn(
                {
                    "state": "expired",
                    "approval_url": None,
                    "user_code": None,
                    "expires_at": None,
                    "message": "Connect request expired. Queue again to start a new request.",
                }
            )

        # 3. No active membership or pending request: fetch protocol + product info and start one.
        try:
            proto_resp = http.request(
                "GET", f"{fac_url}/v1/protocol", timeout=15, allow_redirects=False
            )
            prods_resp = http.request(
                "GET", f"{fac_url}/v1/products", timeout=15, allow_redirects=False
            )
        except requests.RequestException:
            return make_conn(
                {
                    "state": "unreachable",
                    "approval_url": None,
                    "user_code": None,
                    "expires_at": None,
                    "message": "Could not reach the Txpass facilitator.",
                }
            )

        if proto_resp.status_code != 200 or prods_resp.status_code != 200:
            return make_conn(
                {
                    "state": "unreachable",
                    "approval_url": None,
                    "user_code": None,
                    "expires_at": None,
                    "message": "Txpass facilitator returned an unexpected discovery response.",
                }
            )

        proto_data = proto_resp.json()
        audience = str((proto_data.get("delegation") or {}).get("audience") or fac_url)
        products_list = prods_resp.json().get("products") or []
        entry = next(
            (p for p in products_list if isinstance(p, dict) and p.get("product") == prod),
            None,
        )
        if entry is None:
            raise TxpassError(
                "unknown_product",
                f"Product {prod!r} was not found on the Txpass facilitator.",
            )
        recommended_scopes = entry.get("recommended_scopes") or []
        api_origins = entry.get("api_origins") or []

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
            return make_conn(
                {
                    "state": "unreachable",
                    "approval_url": None,
                    "user_code": None,
                    "expires_at": None,
                    "message": "Could not reach the Txpass facilitator to start a connect request.",
                }
            )

        if cr_resp.status_code not in (200, 201):
            return make_conn(
                {
                    "state": "unreachable",
                    "approval_url": None,
                    "user_code": None,
                    "expires_at": None,
                    "message": f"Facilitator refused connect request (HTTP {cr_resp.status_code}).",
                }
            )

        cr = cr_resp.json()
        approval_url = str(cr.get("verification_uri_complete") or cr.get("verification_uri") or "")
        user_code = str(cr.get("user_code") or "")
        expires_at = int(cr.get("expires_at") or (now + 900))
        state["pending"] = {
            "id": str(cr["id"]),
            "approval_url": approval_url,
            "user_code": user_code,
            "expires_at": expires_at,
            "audience": audience,
            "api_origins": api_origins,
        }
        state.pop("last_outcome", None)
        save_state(directory, state)

        msg = f"Approve this agent at {approval_url} (code {user_code}), then queue again."
        print(f"[Txpass] {msg}")
        return make_conn(
            {
                "state": "pending",
                "approval_url": approval_url,
                "user_code": user_code,
                "expires_at": expires_at,
                "message": msg,
            }
        )
