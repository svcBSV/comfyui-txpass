# comfyui-txpass

Publisher-neutral ComfyUI node pack for connecting workflows to Txpass-enabled APIs without placing API keys into ComfyUI or shared workflow files.

Maintained by **Perpetual Data Platforms** (`https://txpass.app`).

## Node

- **Node ID:** `TxpassConnectAgent`
- **Display name:** `Txpass – Connect Agent`
- **Inputs:**
  - `product` (`STRING`, required): product slug on Txpass (for example `imprintai-api`). Choose it from the **Product** list on the Connect panel, or type it. The list shows each product's name with its slug, and only lists products that accept agent sessions. If the list cannot be loaded, type the slug; the publisher of the API can tell you its slug.
  - `profile` (`STRING`, optional, default `default`): lets one machine hold separate agents. Letters, digits, `-` and `_` only.
  - `label` (`STRING`, optional): shown on the Txpass approval screen. Defaults to `ComfyUI / <hostname>`.
- **Outputs:**
  - `connection` (`TXPASS_CONNECTION`): in-memory connection object passed to any publisher's ComfyUI node.
  - `status` (`STRING`): human-readable status message (never contains secrets).

The facilitator address is intentionally not a node input so a shared workflow cannot redirect users to another server. Developers testing against a staging or local facilitator can set `TXPASS_FACILITATOR_URL`.

## How it works

### Connect panel (recommended)

1. Add **Txpass – Connect Agent**, choose the product from the **Product** list on the panel (or type its `product` slug, for example `imprintai-api`), and connect its `connection` output to a publisher node. If the slug is not found, the panel suggests the closest product when there is a close match.
2. Click **Connect** on the node panel. The node generates an agent key on your machine (if needed) and starts a connect request for the product's recommended scopes.
3. Click **Approve** to open the approval link on `txpass.app` in your browser (or use **Copy link** / the selectable link field if your browser does not open automatically). Check that the code matches and approve with your passkey (or optional wallet).
4. Return to ComfyUI. The panel updates to **Connected ✓** automatically — no queue and no page reload required.
5. Queue your workflow.
6. Use **Setup help** for product-specific setup steps, **Manage agents** to review or remove agents on `https://txpass.app/account`, or **Reset** to forget the saved connection, pending request, and pinned identity on this machine (keeping the agent key; Reset does not remove the agent in Txpass).

### Queue fallback (headless or scripted runs)

If you queue a workflow before connecting, the node starts a connect request, prints the approval link and code to the ComfyUI console, and returns a `pending` connection without blocking. Approve the link, then queue again.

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

These rules prevent accidents, not hostile code. Any installed ComfyUI node can run code and read files as that user. Anyone who can use a shared ComfyUI can use, start, or reset its connected agent until it is removed in Txpass. Users should install only packs they trust.

## Requirements

- Python 3.11 or later
- `requests` and `cryptography`

## Running tests

```bash
pytest tests
```
