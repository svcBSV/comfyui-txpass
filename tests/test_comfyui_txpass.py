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


# --- 0.2.0 Connect button, routes, locking, reset, and Fix 1 tests ---

def test_web_directory_exported_and_extension_safe() -> None:
    spec = importlib.util.spec_from_file_location(
        'comfyui_txpass_root_web',
        PACK_ROOT / '__init__.py',
        submodule_search_locations=[str(PACK_ROOT)],
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules['comfyui_txpass_root_web'] = mod
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.modules.pop('comfyui_txpass_root_web', None)
    assert getattr(mod, 'WEB_DIRECTORY', None) == './web'
    js_path = PACK_ROOT / 'web' / 'txpass_connect.js'
    assert js_path.is_file()
    js_text = js_path.read_text(encoding='utf-8')
    assert 'app.registerExtension' in js_text
    assert 'eval(' not in js_text
    assert 'innerHTML' not in js_text


def test_fix1_nested_admission_id_preferred_over_policy_id(isolated_home: Path) -> None:
    from txpass_comfy.service import clear_products_cache

    clear_products_cache()

    class NestedAdmissionTransport(MockTransport):
        def request(self, method: str, url: str, **kwargs: Any) -> Any:
            if '/v1/connect/requests/' in url and method == 'GET' and self.connect_status == 'approved':
                return FakeResponse(
                    200,
                    json_body={
                        'id': url.rsplit('/', 1)[-1],
                        'status': 'approved',
                        'membership': {
                            'issuer': self.issuer_key,
                            'policy_id': self.policy_id,
                            'admission': {'id': 'adm_nested_9999', 'status': 'active'},
                            'scope': self.granted_scope,
                            'expires_at': 2_000_086_400,
                        },
                    },
                )
            return super().request(method, url, **kwargs)

    transport = NestedAdmissionTransport()
    node = TxpassConnectAgent()
    now = lambda: 2_000_000_000

    node.connect('example-api', _http_session=transport, _now_fn=now)
    transport.connect_status = 'approved'
    conn, _ = node.connect('example-api', _http_session=transport, _now_fn=now)
    assert conn.status()['state'] == 'ready'

    ic = TxpassConnectAgent.IS_CHANGED('example-api', 'default')
    assert ic == 'ready:example-api:default:adm_nested_9999'
    assert transport.policy_id not in ic


def test_concurrent_connect_locked_per_profile(isolated_home: Path) -> None:
    import threading
    import time as _time
    from txpass_comfy.service import clear_products_cache, connect_agent

    clear_products_cache()

    class SlowConnectTransport(MockTransport):
        def request(self, method: str, url: str, **kwargs: Any) -> Any:
            if url.endswith('/v1/connect/requests') and method == 'POST':
                _time.sleep(0.05)
            return super().request(method, url, **kwargs)

    transport = SlowConnectTransport()
    now = lambda: 2_000_000_000
    results: list[dict[str, Any]] = []
    errors: list[Exception] = []

    def worker() -> None:
        try:
            r = connect_agent('example-api', 'default', http_session=transport, now_fn=now)
            results.append(r.status)
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert not errors
    assert len(results) == 4
    # Only ONE connect request should have been created across all concurrent callers
    assert transport.request_counter == 1
    urls = {r['approval_url'] for r in results}
    assert urls == {'https://txpass.app/account/connect?r=req_0001'}


def test_reset_forgets_membership_pending_and_pin_but_keeps_key(isolated_home: Path) -> None:
    from txpass_comfy.service import clear_products_cache, connect_agent, get_status, reset_connection

    clear_products_cache()
    transport = MockTransport()
    now = lambda: 2_000_000_000

    connect_agent('example-api', 'default', http_session=transport, now_fn=now)
    transport.connect_status = 'approved'
    res = connect_agent('example-api', 'default', http_session=transport, now_fn=now)
    assert res.status['state'] == 'ready'

    d = profile_dir('example-api', 'default')
    key_before = (d / KEY_FILENAME).read_bytes()

    reset_st = reset_connection('example-api', 'default', http_session=transport)
    assert reset_st['state'] == 'not_connected'
    assert 'does not remove the agent in Txpass' in reset_st['message']

    # Key is kept untouched
    assert (d / KEY_FILENAME).read_bytes() == key_before

    # Status is now not_connected and never mints a session
    st = get_status('example-api', 'default', http_session=transport, now_fn=now)
    assert st['state'] == 'not_connected'
    assert not any(c['url'].endswith('/v1/session') for c in transport.calls)

    # Can now connect and approve with a DIFFERENT Txpass identity (pin was cleared)
    transport.connect_status = 'pending'
    res2 = connect_agent('example-api', 'default', http_session=transport, now_fn=now, start_new_on_terminal=True)
    assert res2.status['state'] == 'pending'
    transport.issuer_key = '03' + 'cc' * 32
    transport.connect_status = 'approved'
    res3 = connect_agent('example-api', 'default', http_session=transport, now_fn=now)
    assert res3.status['state'] == 'ready'


def test_routes_security_origin_content_type_no_secrets_and_docs_url(isolated_home: Path) -> None:
    import asyncio
    from aiohttp import web
    from aiohttp.test_utils import TestClient, TestServer
    from txpass_comfy.routes import register_routes
    from txpass_comfy.service import clear_products_cache

    clear_products_cache()

    class DocsAndRetryTransport(MockTransport):
        def __init__(self) -> None:
            super().__init__()
            self.docs_url = 'https://docs.example.com/setup#comfyui'
            self.poll_status_code = 200
            self.retry_after: str | None = None

        def request(self, method: str, url: str, **kwargs: Any) -> Any:
            if url.endswith('/v1/products'):
                return FakeResponse(
                    200,
                    json_body={
                        'products': [
                            {
                                'product': 'example-api',
                                'docs_url': self.docs_url,
                                'recommended_scopes': self.granted_scope,
                                'api_origins': ['https://api.example.com'],
                            }
                        ]
                    },
                )
            if url.endswith('/v1/connect/requests') and method == 'POST':
                resp = super().request(method, url, **kwargs)
                body = resp.json()
                body['interval'] = 4
                return FakeResponse(201, json_body=body)
            if '/v1/connect/requests/' in url and method == 'GET':
                if self.poll_status_code == 429:
                    return FakeResponse(
                        429,
                        json_body={'error': 'rate_limited'},
                        headers={'Retry-After': self.retry_after or '12'},
                    )
                resp = super().request(method, url, **kwargs)
                hdrs = {'Retry-After': self.retry_after} if self.retry_after else {}
                return FakeResponse(resp.status_code, json_body=resp.json(), headers=hdrs)
            return super().request(method, url, **kwargs)

    transport = DocsAndRetryTransport()
    now = lambda: 2_000_000_000

    async def scenario() -> None:
        app = web.Application()
        routes = web.RouteTableDef()
        register_routes(routes, http_session_factory=lambda: transport, now_fn=now)
        app.add_routes(routes)

        async with TestClient(TestServer(app)) as client:
            same_origin = f'http://{client.host}:{client.port}'

            # 1. Cross-origin rejected (403)
            r_cross = await client.post(
                '/txpass/status',
                headers={'Origin': 'https://evil.example', 'Content-Type': 'application/json'},
                json={'product': 'example-api', 'profile': 'default'},
            )
            assert r_cross.status == 403

            # 2. Null origin rejected (403)
            r_null = await client.post(
                '/txpass/status',
                headers={'Origin': 'null', 'Content-Type': 'application/json'},
                json={'product': 'example-api', 'profile': 'default'},
            )
            assert r_null.status == 403

            # 3. Missing Origin + Referer rejected (403)
            r_no_orig = await client.post(
                '/txpass/status',
                headers={'Content-Type': 'application/json'},
                json={'product': 'example-api', 'profile': 'default'},
            )
            assert r_no_orig.status == 403

            # 4. Sec-Fetch-Site: cross-site rejected (403)
            r_sfs = await client.post(
                '/txpass/status',
                headers={
                    'Origin': same_origin,
                    'Sec-Fetch-Site': 'cross-site',
                    'Content-Type': 'application/json',
                },
                json={'product': 'example-api', 'profile': 'default'},
            )
            assert r_sfs.status == 403

            # 5. Wrong Content-Type rejected (415)
            r_ctype = await client.post(
                '/txpass/status',
                headers={'Origin': same_origin, 'Content-Type': 'text/plain'},
                data='{"product":"example-api"}',
            )
            assert r_ctype.status == 415

            # 6. Invalid slug rejected (400)
            r_bad_slug = await client.post(
                '/txpass/connect',
                headers={'Origin': same_origin, 'Content-Type': 'application/json'},
                json={'product': '../evil', 'profile': 'default'},
            )
            assert r_bad_slug.status == 400

            # 7. Same-origin status returns not_connected + https docs_url, ignores facilitator_url
            r_st0 = await client.post(
                '/txpass/status',
                headers={'Origin': same_origin, 'Content-Type': 'application/json'},
                json={
                    'product': 'example-api',
                    'profile': 'default',
                    'facilitator_url': 'https://attacker.invalid',
                },
            )
            assert r_st0.status == 200
            d0 = await r_st0.json()
            assert set(d0.keys()) == {'state', 'approval_url', 'user_code', 'expires_at', 'interval', 'docs_url', 'message'}
            assert d0['state'] == 'not_connected'
            assert d0['docs_url'] == 'https://docs.example.com/setup#comfyui'
            assert not any('attacker.invalid' in c['url'] for c in transport.calls)

            # 8. Connect starts pending request with interval
            r_conn = await client.post(
                '/txpass/connect',
                headers={'Origin': same_origin, 'Content-Type': 'application/json'},
                json={'product': 'example-api', 'profile': 'default', 'label': 'My PC'},
            )
            assert r_conn.status == 200
            dc = await r_conn.json()
            assert dc['state'] == 'pending'
            assert dc['user_code'] == 'ABCD-EFGH'
            assert dc['approval_url'] == 'https://txpass.app/account/connect?r=req_0001'
            assert dc['interval'] == 4
            assert dc['docs_url'] == 'https://docs.example.com/setup#comfyui'

            # 9. Poll respects Retry-After on 429
            transport.poll_status_code = 429
            transport.retry_after = '15'
            r_429 = await client.post(
                '/txpass/status',
                headers={'Origin': same_origin, 'Content-Type': 'application/json'},
                json={'product': 'example-api', 'profile': 'default'},
            )
            assert r_429.status == 200
            d429 = await r_429.json()
            assert d429['state'] == 'pending'
            assert d429['interval'] == 15

            # 10. Approval transitions to ready; subsequent status reads saved state only (no /v1/session)
            transport.poll_status_code = 200
            transport.retry_after = None
            transport.connect_status = 'approved'
            r_appr = await client.post(
                '/txpass/status',
                headers={'Origin': same_origin, 'Content-Type': 'application/json'},
                json={'product': 'example-api', 'profile': 'default'},
            )
            assert r_appr.status == 200
            da = await r_appr.json()
            assert da['state'] == 'ready'

            calls_before = len(transport.calls)
            r_ready = await client.post(
                '/txpass/status',
                headers={'Origin': same_origin, 'Content-Type': 'application/json'},
                json={'product': 'example-api', 'profile': 'default'},
            )
            assert r_ready.status == 200
            dr = await r_ready.json()
            assert dr['state'] == 'ready'
            assert len(transport.calls) == calls_before
            assert not any(c['url'].endswith('/v1/session') for c in transport.calls)

            # 11. No secrets or file paths in any response
            d_path = str(profile_dir('example-api', 'default'))
            key_text = (profile_dir('example-api', 'default') / KEY_FILENAME).read_text(encoding='utf-8')
            for payload in (d0, dc, d429, da, dr):
                raw = json.dumps(payload)
                assert d_path not in raw
                assert str(isolated_home) not in raw
                assert 'BEGIN PRIVATE KEY' not in raw
                assert key_text[:40] not in raw
                assert transport.session_token not in raw
                assert transport.issuer_key not in raw
                assert transport.policy_id not in raw

            # 12. Reset via route clears connection and keeps key
            r_rst = await client.post(
                '/txpass/reset',
                headers={'Origin': same_origin, 'Content-Type': 'application/json'},
                json={'product': 'example-api', 'profile': 'default'},
            )
            assert r_rst.status == 200
            drst = await r_rst.json()
            assert drst['state'] == 'not_connected'
            assert 'does not remove the agent in Txpass' in drst['message']

    asyncio.run(scenario())


def test_non_https_docs_url_stripped(isolated_home: Path) -> None:
    from txpass_comfy.service import clear_products_cache, get_status

    clear_products_cache()

    class HttpDocsTransport(MockTransport):
        def request(self, method: str, url: str, **kwargs: Any) -> Any:
            if url.endswith('/v1/products'):
                return FakeResponse(
                    200,
                    json_body={
                        'products': [
                            {
                                'product': 'example-api',
                                'docs_url': 'http://insecure.example.com/docs',
                                'recommended_scopes': self.granted_scope,
                                'api_origins': ['https://api.example.com'],
                            }
                        ]
                    },
                )
            return super().request(method, url, **kwargs)

    st = get_status('example-api', 'default', http_session=HttpDocsTransport())
    assert st['docs_url'] is None


# --- 0.3.0 product picker tests ---


CATALOG_0_3 = [
    {
        'product': 'example-api',
        'name': 'Example API',
        'recommended_scopes': [{'method': 'GET', 'pathPattern': '/api/items'}],
        'delegation': {'allow_delegation': True},
    },
    {
        # No recommended scopes: still agent-usable (full product scope is requested).
        'product': 'norec-api',
        'name': 'No Recommendation API',
        'recommended_scopes': [],
        'delegation': {'allow_delegation': True},
    },
    {
        'product': 'paid-only-api',
        'name': 'Paid Only API',
        'delegation': {'allow_delegation': 'paid_only'},
    },
    {
        # Agents disabled by the publisher: hidden from the picker.
        'product': 'closed-api',
        'name': 'Closed API',
        'delegation': {'allow_delegation': False},
    },
    {'product': 'nameless-api'},
    {'product': '../bad slug', 'name': 'Bad'},
    {'product': 'example-api', 'name': 'Duplicate'},
    'not-a-dict',
]


class CatalogTransport(MockTransport):
    def __init__(self, products: Any = None, status: int = 200, fail: bool = False) -> None:
        super().__init__()
        self.products = CATALOG_0_3 if products is None else products
        self.status = status
        self.fail = fail
        self.products_calls = 0

    def request(self, method: str, url: str, **kwargs: Any) -> Any:
        if url.endswith('/v1/products'):
            assert kwargs.get('allow_redirects') is False
            self.products_calls += 1
            self.calls.append({'method': method, 'url': url, 'kwargs': kwargs})
            if self.fail:
                raise requests.ConnectionError('offline')
            return FakeResponse(self.status, json_body={'products': self.products})
        return super().request(method, url, **kwargs)


def test_agent_ready_products_filter_and_sorting() -> None:
    from txpass_comfy.service import agent_ready_products

    got = agent_ready_products(CATALOG_0_3)
    assert got == [
        {'slug': 'example-api', 'name': 'Example API'},
        {'slug': 'nameless-api', 'name': 'nameless-api'},
        {'slug': 'norec-api', 'name': 'No Recommendation API'},
        {'slug': 'paid-only-api', 'name': 'Paid Only API'},
    ]


def test_list_agent_products_uses_cache_and_handles_errors() -> None:
    from txpass_comfy.service import clear_products_cache, list_agent_products

    clear_products_cache()
    ok = CatalogTransport()
    res = list_agent_products(http_session=ok)
    assert [p['slug'] for p in res['products']] == ['example-api', 'nameless-api', 'norec-api', 'paid-only-api']
    assert res['message'] == ''
    list_agent_products(http_session=ok)
    assert ok.products_calls == 1  # served from the 5-minute cache

    clear_products_cache()
    down = list_agent_products(http_session=CatalogTransport(fail=True))
    assert down['products'] == []
    assert 'Type the product slug instead' in down['message']

    clear_products_cache()
    err = list_agent_products(http_session=CatalogTransport(status=503))
    assert err['products'] == []
    assert err['message']

    clear_products_cache()
    none = list_agent_products(http_session=CatalogTransport(products=[CATALOG_0_3[3]]))
    assert none['products'] == []
    assert 'No products' in none['message']
    clear_products_cache()


def test_unknown_product_suggests_close_match(isolated_home: Path) -> None:
    from txpass_comfy.service import clear_products_cache, connect_agent, suggest_product

    clear_products_cache()
    from txpass_comfy.service import agent_ready_products
    products = CATALOG_0_3
    assert suggest_product('exampl-api', products)['slug'] == 'example-api'
    assert suggest_product('Example', products)['slug'] == 'example-api'
    assert suggest_product('Example API', products)['slug'] == 'example-api'
    assert suggest_product('zzzzzz', products) is None
    closed = suggest_product('closed-api', products)
    assert closed is None or closed['slug'] != 'closed-api'

    with pytest.raises(TxpassError) as ei:
        connect_agent('exampl-api', 'default', http_session=CatalogTransport())
    assert ei.value.code == 'unknown_product'
    assert "Did you mean example-api (Example API)?" in ei.value.message

    clear_products_cache()
    with pytest.raises(TxpassError) as ei2:
        connect_agent('zzzzzz', 'default', http_session=CatalogTransport())
    assert ei2.value.code == 'unknown_product'
    assert 'Did you mean' not in ei2.value.message
    assert 'product list' in ei2.value.message
    clear_products_cache()


def test_products_route_same_origin_and_payload(isolated_home: Path) -> None:
    import asyncio
    from aiohttp import web
    from aiohttp.test_utils import TestClient, TestServer
    from txpass_comfy.routes import register_routes
    from txpass_comfy.service import clear_products_cache

    clear_products_cache()
    transport = CatalogTransport()

    async def scenario() -> None:
        app = web.Application()
        routes = web.RouteTableDef()
        register_routes(routes, http_session_factory=lambda: transport)
        app.add_routes(routes)
        async with TestClient(TestServer(app)) as client:
            same_origin = f'http://{client.host}:{client.port}'
            r = await client.post(
                '/txpass/products',
                headers={'Origin': 'https://evil.example', 'Content-Type': 'application/json'},
                json={},
            )
            assert r.status == 403
            r = await client.post('/txpass/products', headers={'Content-Type': 'application/json'}, json={})
            assert r.status == 403
            r = await client.post(
                '/txpass/products',
                headers={'Origin': same_origin, 'Content-Type': 'text/plain'},
                data='{}',
            )
            assert r.status == 415
            assert transport.products_calls == 0

            r = await client.post(
                '/txpass/products',
                headers={'Origin': same_origin, 'Content-Type': 'application/json'},
                json={'facilitator_url': 'https://attacker.invalid'},
            )
            assert r.status == 200
            data = await r.json()
            assert set(data.keys()) == {'products', 'message'}
            assert data['products'][0] == {'slug': 'example-api', 'name': 'Example API'}
            assert all(set(p.keys()) == {'slug', 'name'} for p in data['products'])
            assert not any('attacker.invalid' in c['url'] for c in transport.calls)

            transport.fail = True
            clear_products_cache()
            r = await client.post(
                '/txpass/products',
                headers={'Origin': same_origin, 'Content-Type': 'application/json'},
                json={},
            )
            assert r.status == 200
            data = await r.json()
            assert data['products'] == []
            assert 'Type the product slug instead' in data['message']

    asyncio.run(scenario())
    clear_products_cache()


def test_connect_route_unknown_product_message(isolated_home: Path) -> None:
    import asyncio
    from aiohttp import web
    from aiohttp.test_utils import TestClient, TestServer
    from txpass_comfy.routes import register_routes
    from txpass_comfy.service import clear_products_cache

    clear_products_cache()
    transport = CatalogTransport()

    async def scenario() -> None:
        app = web.Application()
        routes = web.RouteTableDef()
        register_routes(routes, http_session_factory=lambda: transport)
        app.add_routes(routes)
        async with TestClient(TestServer(app)) as client:
            same_origin = f'http://{client.host}:{client.port}'
            r = await client.post(
                '/txpass/connect',
                headers={'Origin': same_origin, 'Content-Type': 'application/json'},
                json={'product': 'exampl-api', 'profile': 'default'},
            )
            assert r.status == 404
            data = await r.json()
            assert data['state'] == 'error'
            assert 'Did you mean example-api (Example API)?' in data['message']

    asyncio.run(scenario())
    clear_products_cache()


def test_panel_js_has_picker_and_product_stays_string() -> None:
    js = (PACK_ROOT / 'web' / 'txpass_connect.js').read_text(encoding='utf-8')
    assert '/txpass/products' in js
    assert 'txpass-product-picker' in js
    spec = TxpassConnectAgent.INPUT_TYPES()
    assert spec['required']['product'][0] == 'STRING'
    assert 'version = "0.3.0"' in (PACK_ROOT / 'pyproject.toml').read_text(encoding='utf-8')
