"""Error and response types for the TXPASS_CONNECTION interface."""

from __future__ import annotations

import json as _json
from types import MappingProxyType
from typing import Any, Mapping


class TxpassError(Exception):
    """Error raised by TxpassConnection without exposing keys or tokens."""

    def __init__(self, code: str, message: str) -> None:
        self.code = str(code)
        self.message = str(message)
        super().__init__(f"{self.code}: {self.message}")


class TxpassResponse:
    """Safe HTTP response wrapper exposing only response headers and body.

    Never wraps or returns requests.Response, which carries request headers
    (including the session Bearer token).
    """

    __slots__ = ("status_code", "ok", "headers", "content")

    def __init__(
        self,
        *,
        status_code: int,
        headers: Mapping[str, str],
        content: bytes,
    ) -> None:
        self.status_code: int = int(status_code)
        self.ok: bool = 200 <= self.status_code < 400
        self.headers: Mapping[str, str] = MappingProxyType(
            {str(k): str(v) for k, v in headers.items()}
        )
        self.content: bytes = bytes(content)

    def json(self) -> Any:
        return _json.loads(self.content.decode("utf-8"))

    def __repr__(self) -> str:
        return f"<TxpassResponse status_code={self.status_code} bytes={len(self.content)}>"
