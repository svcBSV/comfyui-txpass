# comfyui-txpass

Publisher-neutral ComfyUI node pack for connecting workflows to Txpass-enabled APIs without placing API keys into ComfyUI or shared workflow files.

Maintained by **Perpetual Data Platforms** (`https://txpass.app`).

## Node

- **Node ID:** `TxpassConnectAgent`
- **Display name:** `Txpass – Connect Agent`
- **Inputs:**
  - `product` (`STRING`, required): product slug on Txpass (for example `imprintai-api`).
  - `profile` (`STRING`, optional, default `default`): lets one machine hold separate agents. Letters, digits, `-` and `_` only.
  - `label` (`STRING`, optional): shown on the Txpass approval screen. Defaults to `ComfyUI / <hostname>`.
- **Outputs:**
  - `connection` (`TXPASS_CONNECTION`): in-memory connection object passed to any publisher's ComfyUI node.
  - `status` (`STRING`): human-readable status message (never contains secrets).

The facilitator address is intentionally not a node input so a shared workflow cannot redirect users to another server. Developers testing against a staging or local facilitator can set `TXPASS_FACILITATOR_URL`.

## How it works

1. Add **Txpass – Connect Agent** and connect its `connection` output to a publisher node.
2. Queue the workflow once. The node generates an agent key on your machine, starts a connect request for the product's recommended scopes, prints an approval link and code to the ComfyUI console, and returns a `pending` connection (without blocking).
3. Open the link on `txpass.app`, check that the code matches, and approve with your passkey (or optional wallet).
4. Queue the workflow again. The node saves the approved membership and returns a `ready` connection.
5. You can remove the agent at any time on `https://txpass.app/account`; the pack verifies sessions with Txpass before every write, so removal stops the next write immediately.

## Key storage

- Keys and connection state are stored under `~/.txpass-agent/comfyui/<product>/<profile>/` (override base folder with `TXPASS_AGENT_HOME`), separate from the `txpass-agent` CLI key.
- Directories are created with mode `0700` and files with mode `0600` on macOS and Linux, written atomically, and existing keys are never overwritten silently.
- Keys and session tokens are never written into workflows, node inputs/outputs, image metadata, or ComfyUI's `input`, `output`, `temp`, or `user` folders.

## Connection interface for publisher node developers

Publisher nodes do not need to import any Txpass code. Accept an optional `TXPASS_CONNECTION` input and call:

- `connection.version` (`int`, currently `1`)
- `connection.product` (`str`)
- `connection.status() -> dict` (`state`, `approval_url`, `user_code`, `expires_at`, `message`)
- `connection.allows(method: str, path: str) -> bool`
- `connection.request(method, url, *, headers=None, json=None, data=None, files=None, timeout=30) -> TxpassResponse`

## Limits

These rules prevent accidents, not hostile code. Any installed ComfyUI node can run code and read files as that user. Anyone who can use a shared ComfyUI can use its connected agent until it is removed. Users should install only packs they trust.

## Requirements

- Python 3.11 or later
- `requests` and `cryptography`

## Running tests

```bash
pytest tests
```
