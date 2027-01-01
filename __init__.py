"""ComfyUI custom node pack: comfyui-txpass (Perpetual Data Platforms)."""

if __package__:
    from .txpass_comfy import (
        TxpassConnectAgent,
        TxpassConnection,
        TxpassError,
        TxpassResponse,
        register_routes,
    )
else:
    from txpass_comfy import (
        TxpassConnectAgent,
        TxpassConnection,
        TxpassError,
        TxpassResponse,
        register_routes,
    )

WEB_DIRECTORY = "./web"

NODE_CLASS_MAPPINGS = {
    "TxpassConnectAgent": TxpassConnectAgent,
}

NODE_DISPLAY_NAME_MAPPINGS = {
    "TxpassConnectAgent": "Txpass – Connect Agent",
}

try:
    from server import PromptServer as _PromptServer  # type: ignore[import-not-found]
except Exception:
    _PromptServer = None

if _PromptServer is not None and getattr(_PromptServer, "instance", None) is not None:
    register_routes(_PromptServer.instance.routes)

__all__ = [
    "WEB_DIRECTORY",
    "NODE_CLASS_MAPPINGS",
    "NODE_DISPLAY_NAME_MAPPINGS",
    "TxpassConnectAgent",
    "TxpassConnection",
    "TxpassResponse",
    "TxpassError",
]
