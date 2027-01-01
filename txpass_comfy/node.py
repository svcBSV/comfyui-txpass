"""ComfyUI node: TxpassConnectAgent ("Txpass – Connect Agent")."""

from __future__ import annotations

import time
from typing import Any, Callable

import requests

from .connection import TxpassConnection
from .errors import TxpassError
from .service import connect_agent
from .storage import load_state, profile_dir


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
        http = _http_session if _http_session is not None else requests.Session()
        now_fn = _now_fn if _now_fn is not None else (lambda: int(time.time()))

        res = connect_agent(
            product,
            profile,
            label,
            http_session=http,
            now_fn=now_fn,
            log_pending=True,
            start_new_on_terminal=False,
        )

        conn = TxpassConnection(
            product=product.strip(),
            status_info=res.status,
            scope=res.scope,
            api_origins=res.api_origins,
            facilitator_url=res.facilitator_url,
            audience=res.audience,
            private_key=res.private_key,
            issuer=res.issuer,
            policy_id=res.policy_id,
            state_dir=res.state_dir,
            http_session=http,
            now_fn=now_fn,
        )
        return (conn, str(res.status.get("message", "")))
