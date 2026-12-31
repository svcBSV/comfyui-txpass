"""Comprehensive test suite for comfyui-txpass (spec 2.1–2.7)."""

from __future__ import annotations

import ast
import importlib.util
import json
import math
import os
import stat
import sys
from pathlib import Path
from typing import Any

import pytest
import requests

PACK_ROOT = Path(__file__).resolve().parents[1]
if str(PACK_ROOT) not in sys.path:
    sys.path.insert(0, str(PACK_ROOT))

from txpass_comfy import (
    TxpassConnectAgent,
    TxpassConnection,
    TxpassError,
    TxpassResponse,
)
from txpass_comfy.storage import KEY_FILENAME, STATE_FILENAME, profile_dir


class FakeResponse:
    """Minimal requests.Response stand-in supporting json() and iter_content()."""

    def __init__(
        self,
        status_code: int,
        *,
        json_body: Any = None,
        content: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        self.status_code = status_code
        self.headers = headers or {}
        if content is not None:
            self._content = content
        elif json_body is not None:
            self._content = json.dumps(json_body).encode("utf-8")
        else:
            self._content = b""
        self.closed = False

    def json(self) -> Any:
        return json.loads(self._content.decode("utf-8"))

    def iter_content(self, chunk_size: int = 65536):
        for i in range(0, len(self._content), chunk_size):
            yield self._content[i : i + chunk_size]

    def close(self) -> None:
        self.closed = True


class MockTransport(requests.Session):
    """In-memory mock for both facilitator and publisher API requests."""

    def __init__(self) -> None:
        super().__init__()
        self.calls: list[dict[str, Any]] = []
        self.connect_status = "pending"
        self.issuer_key = "02" + "aa" * 32
        self.policy_id = "11" * 16
        self.admission_id = "22" * 16
        self.session_token = "eyJ.secret-jwt-token.sig"
        self.introspect_active = True
        self.agent_removed = False
        self.fail_api_with: Exception | None = None
        self.api_status = 200
        self.api_content: bytes | None = None
        self.api_json: Any = {"ok": True, "id": "rec_123"}
        self.request_counter = 0
        self.granted_scope = [
            {"method": "POST", "pathPattern": "/api/items"},
            {"method": "GET", "pathPattern": "/api/items/:itemId"},
            {"method": "POST", "pathPattern": "/api/upload"},
        ]

    def request(self, method: str, url: str, **kwargs: Any) -> Any:
        assert kwargs.get('allow_redirects') is False, 'Redirects must never be followed'
        self.calls.append({'method': method, 'url': url, 'kwargs': kwargs})

        if url.endswith('/v1/protocol'):
            return FakeResponse(
                200,
                json_body={
                    "delegation": {"audience": "https://txpass.app"},
                    "agent": {"request_auth": ["txpass-agent-request-v1"]},
                },
            )
        if url.endswith('/v1/products'):
            return FakeResponse(
                200,
                json_body={
                    "products": [
                        {
                            "product": "example-api",
                            "recommended_scopes": self.granted_scope,
                            "api_origins": ["https://api.example.com"],
                        }
                    ]
                },
            )
        if url.endswith('/v1/connect/requests') and method == 'POST':
            self.request_counter += 1
            headers = kwargs.get('headers') or {}
            for h in (
                "Txpass-Agent-Key",
                "Txpass-Agent-Timestamp",
                "Txpass-Agent-Nonce",
                "Txpass-Agent-Signature",
            ):
                assert h in headers, f'Missing signed header {h}'
            req_id = f'req_{self.request_counter:04d}'
            return FakeResponse(
                201,
                json_body={
                    "id": req_id,
                    "user_code": "ABCD-EFGH",
                    "verification_uri_complete": f"https://txpass.app/account/connect?r={req_id}",
                    "expires_at": 2_000_000_900,
                },
            )
        if '/v1/connect/requests/' in url and method == 'GET':
            if self.connect_status == 'approved':
                return FakeResponse(
                    200,
                    json_body={
                        "id": url.rsplit("/", 1)[-1],
                        "status": "approved",
                        "membership": {
                            "issuer": self.issuer_key,
                            "policy_id": self.policy_id,
                            "admission_id": self.admission_id,
                            "scope": self.granted_scope,
                            "expires_at": 2_000_086_400,
                        },
                    },
                )
            return FakeResponse(
                200,
                json_body={
                    "id": url.rsplit("/", 1)[-1],
                    "status": self.connect_status,
                    "user_code": "ABCD-EFGH",
                    "expires_at": 2_000_000_900,
                },
            )
        if url.endswith('/v1/session') and method == 'POST':
            if self.agent_removed:
                return FakeResponse(
                    403,
                    json_body={"error": "agent_removed", "message": "Removed by owner."},
                )
            return FakeResponse(
                200,
                json_body={
                    "token_type": "Bearer",
                    "access_token": self.session_token,
                    "expires_at": 2_000_001_800,
                },
            )
        if url.endswith('/v1/session/introspect') and method == 'POST':
            return FakeResponse(200, json_body={'active': self.introspect_active})

        if url.startswith('https://api.example.com'):
            if self.fail_api_with is not None:
                raise self.fail_api_with
            return FakeResponse(
                self.api_status,
                json_body=None if self.api_content is not None else self.api_json,
                content=self.api_content,
                headers={"Content-Type": "application/octet-stream" if self.api_content is not None else "application/json", "X-Resp-Only": "yes"},
            )
        raise AssertionError(f'Unexpected URL {method} {url}')


@pytest.fixture
def isolated_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    home = tmp_path / 'agent-home'
    monkeypatch.setenv('TXPASS_AGENT_HOME', str(home))
    monkeypatch.delenv('TXPASS_FACILITATOR_URL', raising=False)
    return home


def test_node_metadata_and_no_facilitator_input() -> None:
    spec = importlib.util.spec_from_file_location('comfyui_txpass_root', PACK_ROOT / '__init__.py')
    assert spec is not None and spec.loader is not None
    inputs = TxpassConnectAgent.INPUT_TYPES()
    all_inputs = set(inputs.get('required', {})) | set(inputs.get('optional', {}))
    assert 'product' in inputs['required']
    assert 'profile' in inputs['optional']
    assert 'label' in inputs['optional']
    assert not any('facilitator' in k.lower() or 'url' in k.lower() for k in all_inputs)
    assert TxpassConnectAgent.RETURN_TYPES == ('TXPASS_CONNECTION', 'STRING')


def test_queue_pending_then_approve_and_is_changed_caching(isolated_home: Path, capsys: pytest.CaptureFixture[str]) -> None:
    transport = MockTransport()
    node = TxpassConnectAgent()
    now = lambda: 2_000_000_000

    # Before first queue: IS_CHANGED is NaN
    assert math.isnan(TxpassConnectAgent.IS_CHANGED('example-api', 'default'))

    # First queue: starts connect request, returns pending, prints link and code, writes nothing
    conn1, msg1 = node.connect('example-api', _http_session=transport, _now_fn=now)
    st1 = conn1.status()
    assert st1['state'] == 'pending'
    assert st1['approval_url'] == 'https://txpass.app/account/connect?r=req_0001'
    assert st1['user_code'] == 'ABCD-EFGH'
    assert st1['expires_at'] == 2_000_000_900
    assert 'ABCD-EFGH' in capsys.readouterr().out
    assert 'ABCD-EFGH' in msg1
    assert not conn1.allows('POST', '/api/items')
    with pytest.raises(TxpassError) as exc:
        conn1.request('POST', 'https://api.example.com/api/items', json={'a': 1})
    assert exc.value.code == 'not_ready'
    assert not any(c['url'].startswith('https://api.example.com') for c in transport.calls)
    assert math.isnan(TxpassConnectAgent.IS_CHANGED('example-api', 'default'))

    # Second queue while still pending: polls once and reuses the same link and code
    conn2, _ = node.connect('example-api', _http_session=transport, _now_fn=now)
    assert conn2.status()['state'] == 'pending'
    assert conn2.status()['approval_url'] == 'https://txpass.app/account/connect?r=req_0001'
    assert transport.request_counter == 1

    # Owner approves -> next queue becomes ready
    transport.connect_status = 'approved'
    conn3, _ = node.connect('example-api', _http_session=transport, _now_fn=now)
    assert conn3.version == 1
    assert conn3.product == 'example-api'
    assert conn3.status()['state'] == 'ready'
    assert conn3.allows('POST', '/api/items')
    assert conn3.allows('GET', '/api/items/job-99')
    assert not conn3.allows('DELETE', '/api/items/job-99')

    # Two identical queues after approval return the EXACT same stable IS_CHANGED value
    ic1 = TxpassConnectAgent.IS_CHANGED('example-api', 'default')
    ic2 = TxpassConnectAgent.IS_CHANGED('example-api', 'default')
    assert isinstance(ic1, str) and ic1 == ic2

    # Authorized API write works, calls introspect first, and strips caller auth headers
    resp = conn3.request(
        'POST',
        'https://api.example.com/api/items',
        headers={'Authorization': 'Bearer caller-fake', 'Cookie': 'sid=1', 'X-API-Key': 'k', 'X-Custom': 'ok'},
        json={'name': 'test'},
    )
    assert isinstance(resp, TxpassResponse)
    assert not isinstance(resp, requests.Response)
    assert resp.status_code == 200
    assert resp.ok is True
    assert resp.json() == {'ok': True, 'id': 'rec_123'}
    assert dict(resp.headers) == {'Content-Type': 'application/json', 'X-Resp-Only': 'yes'}

    api_call = [c for c in transport.calls if c['url'] == 'https://api.example.com/api/items'][-1]
    sent_headers = api_call['kwargs']['headers']
    assert sent_headers['Authorization'] == f'Bearer {transport.session_token}'
    assert 'Cookie' not in sent_headers
    assert 'X-API-Key' not in sent_headers
    assert sent_headers['X-Custom'] == 'ok'
    # Introspect ran immediately before the write
    introspect_idx = max(i for i, c in enumerate(transport.calls) if c['url'].endswith('/v1/session/introspect'))
    api_idx = max(i for i, c in enumerate(transport.calls) if c['url'] == 'https://api.example.com/api/items')
    assert introspect_idx < api_idx


def test_removing_agent_stops_next_write(isolated_home: Path) -> None:
    transport = MockTransport()
    node = TxpassConnectAgent()
    now = lambda: 2_000_000_000

    node.connect('example-api', _http_session=transport, _now_fn=now)
    transport.connect_status = 'approved'
    conn, _ = node.connect('example-api', _http_session=transport, _now_fn=now)
    assert conn.request('GET', 'https://api.example.com/api/items/1').ok

    # Owner removes agent in Txpass
    transport.introspect_active = False
    transport.agent_removed = True
    calls_before = len([c for c in transport.calls if c['url'].startswith('https://api.example.com')])

    with pytest.raises(TxpassError) as exc:
        conn.request('POST', 'https://api.example.com/api/items', json={'x': 1})
    assert exc.value.code == 'agent_removed'
    assert conn.status()['state'] == 'removed'
    # Write never reached publisher API
    calls_after = len([c for c in transport.calls if c['url'].startswith('https://api.example.com')])
    assert calls_after == calls_before
    # IS_CHANGED flips back to NaN so next queue starts a new connect request
    assert math.isnan(TxpassConnectAgent.IS_CHANGED('example-api', 'default'))


def test_origin_and_scope_refused_locally(isolated_home: Path) -> None:
    transport = MockTransport()
    node = TxpassConnectAgent()
    now = lambda: 2_000_000_000
    node.connect('example-api', _http_session=transport, _now_fn=now)
    transport.connect_status = 'approved'
    conn, _ = node.connect('example-api', _http_session=transport, _now_fn=now)

    before = len(transport.calls)
    with pytest.raises(TxpassError) as e1:
        conn.request('GET', 'https://evil.example.net/api/items/1')
    assert e1.value.code == 'origin_not_allowed'

    with pytest.raises(TxpassError) as e2:
        conn.request('GET', 'http://api.example.com/api/items/1')
    assert e2.value.code == 'origin_not_allowed'

    with pytest.raises(TxpassError) as e3:
        conn.request('POST', 'https://api.example.com/api/admin/delete')
    assert e3.value.code == 'scope_denied'

    # Zero network calls made for locally refused requests
    assert len(transport.calls) == before


def test_secrets_never_exposed_in_repr_status_state_or_errors(isolated_home: Path) -> None:
    transport = MockTransport()
    node = TxpassConnectAgent()
    now = lambda: 2_000_000_000
    node.connect('example-api', _http_session=transport, _now_fn=now)
    transport.connect_status = 'approved'
    conn, status_str = node.connect('example-api', _http_session=transport, _now_fn=now)
    resp = conn.request('GET', 'https://api.example.com/api/items/42')

    d = profile_dir('example-api', 'default')
    key_text = (d / KEY_FILENAME).read_text(encoding='utf-8')
    state_text = (d / STATE_FILENAME).read_text(encoding='utf-8')
    token = transport.session_token

    for surface in (repr(conn), str(conn), repr(resp), str(conn.status()), status_str, state_text):
        assert token not in surface
        assert 'BEGIN PRIVATE KEY' not in surface
        assert key_text[:40] not in surface

    # Private key and token are not public attributes
    assert not hasattr(conn, 'private_key')
    assert not hasattr(conn, 'token')
    assert not hasattr(conn, 'access_token')

    # File permissions on POSIX: 0700 dir, 0600 files
    if os.name == 'posix':
        assert stat.S_IMODE(d.stat().st_mode) == 0o700
        assert stat.S_IMODE((d / KEY_FILENAME).stat().st_mode) == 0o600
        assert stat.S_IMODE((d / STATE_FILENAME).stat().st_mode) == 0o600


def test_pinned_identity_refuses_different_approver(isolated_home: Path) -> None:
    transport = MockTransport()
    node = TxpassConnectAgent()
    now = lambda: 2_000_000_000
    node.connect('example-api', _http_session=transport, _now_fn=now)
    transport.connect_status = 'approved'
    conn, _ = node.connect('example-api', _http_session=transport, _now_fn=now)

    # Remove agent, then start a new request approved by a DIFFERENT identity
    transport.introspect_active = False
    transport.agent_removed = True
    with pytest.raises(TxpassError):
        conn.request('POST', 'https://api.example.com/api/items', json={})

    transport.agent_removed = False
    transport.connect_status = 'pending'
    c_pending, _ = node.connect('example-api', _http_session=transport, _now_fn=now)
    assert c_pending.status()['state'] == 'pending'

    transport.issuer_key = '03' + 'bb' * 32
    transport.connect_status = 'approved'
    c_refused, msg = node.connect('example-api', _http_session=transport, _now_fn=now)
    assert c_refused.status()['state'] == 'denied'
    assert 'different Txpass identity' in msg


def test_multipart_upload_binary_response_and_no_write_retry(isolated_home: Path) -> None:
    transport = MockTransport()
    node = TxpassConnectAgent()
    now = lambda: 2_000_000_000
    node.connect('example-api', _http_session=transport, _now_fn=now)
    transport.connect_status = 'approved'
    conn, _ = node.connect('example-api', _http_session=transport, _now_fn=now)

    # 4 MiB binary response + multipart upload returned without truncation
    big_png = b'\x89PNG\r\n\x1a\n' + (b'\xab' * (4 * 1024 * 1024))
    transport.api_content = big_png
    resp = conn.request(
        'POST',
        'https://api.example.com/api/upload',
        files={'file': ('img.png', b'hello-bytes', 'image/png')},
    )
    assert resp.status_code == 200
    assert resp.content == big_png

    # Never retry a write after timeout
    transport.fail_api_with = requests.Timeout('timed out')
    before = len([c for c in transport.calls if c['url'].endswith('/api/upload')])
    with pytest.raises(TxpassError) as exc:
        conn.request('POST', 'https://api.example.com/api/upload', json={'a': 1})
    assert exc.value.code == 'request_failed'
    after = len([c for c in transport.calls if c['url'].endswith('/api/upload')])
    assert after - before == 1


def test_corrupt_key_never_overwritten_silently(isolated_home: Path) -> None:
    d = profile_dir('example-api', 'default')
    d.mkdir(parents=True, exist_ok=True)
    (d / KEY_FILENAME).write_bytes(b'not-a-valid-pem-key')
    node = TxpassConnectAgent()
    with pytest.raises(TxpassError) as exc:
        node.connect('example-api', _http_session=MockTransport())
    assert exc.value.code == 'key_corrupt'
    assert (d / KEY_FILENAME).read_bytes() == b'not-a-valid-pem-key'


def test_pack_source_has_no_subprocess_eval_or_exec() -> None:
    forbidden_imports = {'subprocess', 'pip'}
    forbidden_calls = {'eval', 'exec', '__import__'}
    for py_file in list((PACK_ROOT / 'txpass_comfy').glob('*.py')) + [PACK_ROOT / '__init__.py']:
        tree = ast.parse(py_file.read_text(encoding='utf-8'), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name.split('.')[0] not in forbidden_imports, py_file
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert node.module.split('.')[0] not in forbidden_imports, py_file
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id not in forbidden_calls, py_file
