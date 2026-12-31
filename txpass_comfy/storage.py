"""Safe local key and connection state storage for comfyui-txpass.

Keys are stored under ~/.txpass-agent/comfyui/<product>/<profile>/ (or
$TXPASS_AGENT_HOME/comfyui/<product>/<profile>/), separate from the
txpass-agent CLI key, with 0700 directory and 0600 file permissions on
POSIX systems. Writes are atomic and never overwrite an existing key silently.
"""

from __future__ import annotations

import json
import os
import re
import secrets
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ec

from .errors import TxpassError
from .signing import (
    generate_private_key,
    load_private_key_pem,
    serialize_private_key_pem,
)

SLUG_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
KEY_FILENAME = "agent-key.pem"
STATE_FILENAME = "state.json"


def validate_slug(value: str, field_name: str) -> str:
    cleaned = (value or "").strip()
    if not cleaned or not SLUG_RE.match(cleaned):
        raise TxpassError(
            "invalid_input",
            f"{field_name} must be 1-64 characters of letters, digits, '-' or '_'.",
        )
    return cleaned


def agent_home_dir() -> Path:
    override = os.environ.get("TXPASS_AGENT_HOME", "").strip()
    if override:
        return Path(override).expanduser()
    return Path.home() / ".txpass-agent"


def profile_dir(product: str, profile: str = "default") -> Path:
    prod = validate_slug(product, "product")
    prof = validate_slug(profile or "default", "profile")
    return agent_home_dir() / "comfyui" / prod / prof


def _chmod_if_posix(path: Path, mode: int) -> None:
    if os.name == "posix":
        os.chmod(path, mode)


def ensure_profile_dir(directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    _chmod_if_posix(directory, 0o700)


def atomic_write_bytes(path: Path, data: bytes) -> None:
    ensure_profile_dir(path.parent)
    tmp_name = f".{path.name}.{secrets.token_hex(8)}.tmp"
    tmp_path = path.parent / tmp_name
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = os.open(str(tmp_path), flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        _chmod_if_posix(tmp_path, 0o600)
        os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def load_or_create_key(directory: Path) -> ec.EllipticCurvePrivateKey:
    """Load existing key or create a new one atomically.

    Never overwrites an existing key file silently.
    """
    ensure_profile_dir(directory)
    key_path = directory / KEY_FILENAME
    if key_path.exists():
        try:
            return load_private_key_pem(key_path.read_bytes())
        except Exception as exc:
            raise TxpassError(
                "key_corrupt",
                f"Existing agent key at {key_path} could not be read; remove it manually to reset.",
            ) from exc

    key = generate_private_key()
    pem = serialize_private_key_pem(key)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    try:
        fd = os.open(str(key_path), flags, 0o600)
    except FileExistsError:
        return load_private_key_pem(key_path.read_bytes())
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(pem)
            f.flush()
            os.fsync(f.fileno())
        _chmod_if_posix(key_path, 0o600)
    except Exception:
        try:
            key_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return key


def load_state(directory: Path) -> dict[str, Any]:
    state_path = directory / STATE_FILENAME
    if not state_path.exists():
        return {}
    try:
        raw = json.loads(state_path.read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else {}
    except Exception:
        return {}


def save_state(directory: Path, state: dict[str, Any]) -> None:
    payload = json.dumps(state, indent=2, sort_keys=True).encode("utf-8")
    atomic_write_bytes(directory / STATE_FILENAME, payload)
