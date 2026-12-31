"""ComfyUI custom node pack: comfyui-txpass (Perpetual Data Platforms)."""

if __package__:
    from .txpass_comfy import (
        TxpassConnectAgent,
        TxpassConnection,
        TxpassError,
        TxpassResponse,
    )
else:
    from txpass_comfy import (
        TxpassConnectAgent,
        TxpassConnection,
        TxpassError,
        TxpassResponse,
    )

NODE_CLASS_MAPPINGS = {
    "TxpassConnectAgent": TxpassConnectAgent,
}

NODE_DISPLAY_NAME_MAPPINGS = {
    "TxpassConnectAgent": "Txpass – Connect Agent",
}

__all__ = [
    "NODE_CLASS_MAPPINGS",
    "NODE_DISPLAY_NAME_MAPPINGS",
    "TxpassConnectAgent",
    "TxpassConnection",
    "TxpassResponse",
    "TxpassError",
]
