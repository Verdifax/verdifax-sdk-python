"""Case list group e_sdk, SDK transport rows (December 8, 2026).

Each test is named after its case ID and checks the "Right answer" column of
business-records/case-list/E-sdks-connector-cli.md against the working tree.
Nothing reaches the network: httpx.MockTransport, or a server on 127.0.0.1.
Rows whose right answer the code does not give today are in
test_caselist_e_sdk_tx_open.py, skipped.
"""

from __future__ import annotations

import http.server
import inspect
import json
import socket
import threading
import time
from typing import Any, Callable

import httpx
import pytest

import verdifax
from tests.conftest import (
    PROGRAM_ID,
    REGISTRY_RECORD_HASH,
    ROUTE_ID,
    make_execute_response,
)
from verdifax import (
    APIError,
    AsyncVerdifaxClient,
    StageError,
    ValidationError,
    VerdifaxClient,
    VerdifaxError,
)
from verdifax import _retry
from verdifax._signing import generate_request_key
from verdifax._validation import validate_hex64, validate_route_id
from verdifax.exceptions import ConnectionError as VerdifaxConnectionError

ENV_NAMES = (
    "VERDIFAX_BASE_URL",
    "VERDIFAX_API_URL",
    "VERDIFAX_API_KEY",
    "VERDIFAX_TIMEOUT_MS",
    "VERDIFAX_USER_AGENT",
    "VERDIFAX_MAX_RETRIES",
    "VERDIFAX_SIGNING_KEY",
)


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for name in ENV_NAMES:
        monkeypatch.delenv(name, raising=False)


def _recording(answers: list[Any]) -> tuple[list[httpx.Request], httpx.MockTransport]:
    """A transport that answers each request with the next item of answers.

    An item is an httpx.Response, an exception to raise, or a callable
    taking the request.
    """
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        item = answers[min(len(seen), len(answers)) - 1]
        if isinstance(item, BaseException):
            raise item
        if callable(item):
            return item(request)
        return item

    return seen, httpx.MockTransport(handler)


def _client(answers: list[Any], **kwargs: Any) -> tuple[list[httpx.Request], VerdifaxClient]:
    seen, transport = _recording(answers)
    kwargs.setdefault("base_url", "http://mock.invalid")
    kwargs.setdefault("api_key", "k")
    kwargs.setdefault("retry_base_delay", 0)
    return seen, VerdifaxClient(transport=transport, **kwargs)


def _execute(client: VerdifaxClient, route_id: str = ROUTE_ID, **kwargs: Any) -> Any:
    return client.execute("p", PROGRAM_ID, route_id, REGISTRY_RECORD_HASH, **kwargs)


class _Server:
    """A real HTTP server on 127.0.0.1 answering from a script."""

    def __init__(self, handler: Callable[[http.server.BaseHTTPRequestHandler, int], None]):
        self.paths: list[str] = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                pass

            def _answer(self) -> None:
                outer.paths.append(self.path)
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    self.rfile.read(length)
                try:
                    handler(self, len(outer.paths))
                except (BrokenPipeError, ConnectionResetError):
                    pass

            do_GET = do_POST = do_HEAD = _answer

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# ── Client construction and settings ─────────────────────────────────────────


def test_case_e_tx_01_default_base_url_is_production():
    # E-tx-01
    seen, transport = _recording([httpx.Response(200, json={"ok": True})])
    client = VerdifaxClient(transport=transport)
    assert client.base_url == "https://api.verdifax.com"
    client.health()
    assert str(seen[0].url) == "https://api.verdifax.com/health"
    assert AsyncVerdifaxClient().base_url == "https://api.verdifax.com"


def test_case_e_tx_04_base_url_without_scheme_is_a_connection_error():
    # E-tx-04
    client = VerdifaxClient(base_url="api.verdifax.com", retry_base_delay=0)
    with pytest.raises(VerdifaxConnectionError):
        client.health()
    with pytest.raises(VerdifaxConnectionError):
        _execute(client)


def test_case_e_tx_08_empty_base_url_env_is_unset(monkeypatch):
    # E-tx-08
    monkeypatch.setenv("VERDIFAX_BASE_URL", "")
    assert VerdifaxClient().base_url == "https://api.verdifax.com"
    assert verdifax.from_env().base_url == "https://api.verdifax.com"
    monkeypatch.setenv("VERDIFAX_API_URL", "http://fallback.invalid")
    assert VerdifaxClient().base_url == "http://fallback.invalid"
    assert verdifax.from_env().base_url == "http://fallback.invalid"
    assert AsyncVerdifaxClient().base_url == "http://fallback.invalid"


def test_case_e_tx_12_empty_api_key_env_sends_no_key(monkeypatch):
    # E-tx-12
    monkeypatch.setenv("VERDIFAX_API_KEY", "")
    seen, transport = _recording([httpx.Response(200, json={"ok": True})])
    client = VerdifaxClient(base_url="http://mock.invalid", transport=transport)
    assert not client.api_key
    client.health()
    assert "X-Verdifax-Key" not in seen[0].headers
    assert not verdifax.from_env().api_key


# ── Environment builders ─────────────────────────────────────────────────────


def test_case_e_tenv_05_negative_max_retries_env_turns_retries_off(monkeypatch):
    # E-tenv-05
    monkeypatch.setenv("VERDIFAX_MAX_RETRIES", "-1")
    monkeypatch.setenv("VERDIFAX_BASE_URL", "http://mock.invalid")
    client = verdifax.from_env()
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(503, json={"error": "down"})

    client._http._transport = httpx.MockTransport(handler)
    with pytest.raises(APIError) as caught:
        client.health()
    assert caught.value.status_code == 503
    assert len(seen) == 1


@pytest.mark.parametrize("value", [None, ""])
def test_case_e_tenv_06_timeout_env_unset_or_empty_is_90_seconds(monkeypatch, value):
    # E-tenv-06
    if value is not None:
        monkeypatch.setenv("VERDIFAX_TIMEOUT_MS", value)
    client = verdifax.from_env()
    assert client.timeout == 90.0
    assert client._http.timeout.read == 90.0


def test_case_e_tenv_07_signing_key_is_never_read_from_env(monkeypatch):
    # E-tenv-07
    monkeypatch.setenv("VERDIFAX_SIGNING_KEY", "00" * 32)
    monkeypatch.setenv("VERDIFAX_REQUEST_KEY", "00" * 32)
    assert verdifax.from_env()._signing_key is None
    assert VerdifaxClient()._signing_key is None
    assert AsyncVerdifaxClient()._signing_key is None


# ── Retries and backoff ──────────────────────────────────────────────────────


def test_case_e_rt_04_budget_spent_on_503_is_the_api_error():
    # E-rt-04
    seen, client = _client([httpx.Response(503, json={"error": "down for maintenance"})])
    with pytest.raises(APIError) as caught:
        client.health()
    assert caught.value.status_code == 503
    assert "down for maintenance" in str(caught.value)
    assert len(seen) == 4


def test_case_e_rt_07_get_500_is_not_retried():
    # E-rt-07
    seen, client = _client([httpx.Response(500, json={"error": "boom"})])
    with pytest.raises(APIError) as caught:
        client.health()
    assert caught.value.status_code == 500
    assert len(seen) == 1


@pytest.mark.parametrize("method", ["HEAD", "OPTIONS"])
def test_case_e_rt_10_head_and_options_are_retried_like_get(method):
    # E-rt-10
    seen, client = _client([httpx.Response(503), httpx.Response(200)])
    response = client._http.request(method, "/health")
    assert response.status_code == 200
    assert [r.method for r in seen] == [method, method]


def test_case_e_rt_12_negative_max_retries_sends_one_request():
    # E-rt-12
    seen, client = _client([httpx.Response(503, json={"error": "down"})], max_retries=-1)
    with pytest.raises(APIError):
        client.health()
    assert len(seen) == 1
    seen, client = _client([httpx.ConnectError("refused")], max_retries=-5)
    with pytest.raises(VerdifaxConnectionError):
        client.health()
    assert len(seen) == 1


def test_case_e_rt_14_long_retry_after_returns_at_once():
    # E-rt-14 (regression test: tests/test_case_list_k.py::test_case_e_rt14_*)
    seen, client = _client(
        [
            httpx.Response(
                429, json={"error": "rate limit exceeded"}, headers={"Retry-After": "86400"}
            )
        ]
    )
    with pytest.raises(APIError) as caught:
        client.health()
    assert caught.value.status_code == 429
    assert len(seen) == 1
    short = httpx.Response(429, headers={"Retry-After": "60"})
    assert _retry.retry_wait(short, 0.0, 1) == 60.0


# ── Timeouts ─────────────────────────────────────────────────────────────────


def test_case_e_to_02_slow_get_is_a_connection_error_after_the_timeout():
    # E-to-02
    def slow(handler: http.server.BaseHTTPRequestHandler, n: int) -> None:
        time.sleep(1.0)
        handler.send_response(200)
        handler.end_headers()

    server = _Server(slow)
    try:
        client = VerdifaxClient(base_url=server.base, timeout=0.2, max_retries=0)
        started = time.monotonic()
        with pytest.raises(VerdifaxConnectionError) as caught:
            client.health()
        assert not isinstance(caught.value, APIError)
        assert time.monotonic() - started < 0.9
        client.close()
    finally:
        server.close()


def test_case_e_to_05_negative_timeout_is_a_verdifax_error(monkeypatch):
    # E-to-05 (regression test: tests/test_case_list_k.py::test_case_e_to05_*)
    with pytest.raises(VerdifaxError):
        VerdifaxClient(timeout=-1)
    with pytest.raises(VerdifaxError):
        AsyncVerdifaxClient(timeout=-1)
    monkeypatch.setenv("VERDIFAX_TIMEOUT_MS", "-1")
    with pytest.raises(VerdifaxError):
        verdifax.from_env()


# ── HTTP status to error mapping ─────────────────────────────────────────────


@pytest.mark.parametrize(
    "body", [{"error": "period too recent"}, {"error": "x", "error_stage": ""}]
)
def test_case_e_err_02_422_without_a_stage_is_an_api_error(body):
    # E-err-02
    _, client = _client([httpx.Response(422, json=body)])
    with pytest.raises(APIError) as caught:
        client.create_summary("2026-12-01", "2026-12-07")
    assert not isinstance(caught.value, StageError)
    assert caught.value.status_code == 422


def test_case_e_err_09_413_is_an_api_error_with_the_message():
    # E-err-09
    _, client = _client([httpx.Response(413, json={"error": "request body too large"})])
    with pytest.raises(APIError) as caught:
        client.download_audit_pdf(7, ai_output_text="answer")
    assert caught.value.status_code == 413
    assert "request body too large" in str(caught.value)


def test_case_e_err_10_trial_quota_429_on_execute_is_not_retried():
    # E-err-10
    body = {
        "error": "trial_quota_exceeded",
        "message": "This trial key has used its runs.",
        "limit": 100,
        "used": 100,
        "window_days": 30,
    }
    seen, client = _client([httpx.Response(429, json=body, headers={"Retry-After": "86400"})])
    with pytest.raises(APIError) as caught:
        _execute(client)
    assert len(seen) == 1
    assert caught.value.status_code == 429
    assert caught.value.message == "trial_quota_exceeded"
    assert caught.value.response_body["message"] == body["message"]
    assert caught.value.response_body["limit"] == 100


def test_case_e_err_12_html_error_body_is_an_api_error_with_the_reason():
    # E-err-12
    html = "<html><body>Bad gateway from the proxy</body></html>"
    _, client = _client([httpx.Response(500, text=html, headers={"Content-Type": "text/html"})])
    with pytest.raises(APIError) as caught:
        client.health()
    assert caught.value.status_code == 500
    assert caught.value.message == "Internal Server Error"
    # response_body None is checked in test_caselist_e_sdk_tx_open.py (today it is {}).


def test_case_e_err_13_empty_error_body_message_is_the_reason_phrase():
    # E-err-13
    _, client = _client([httpx.Response(500, content=b"")])
    with pytest.raises(APIError) as caught:
        client.health()
    assert caught.value.message == "Internal Server Error"
    _, client = _client([httpx.Response(599, content=b"")])
    with pytest.raises(APIError) as caught:
        client.health()
    assert caught.value.message == "request failed"


# ── Response parsing ─────────────────────────────────────────────────────────


def test_case_e_rsp_02_2xx_not_json_is_an_sdk_error():
    # E-rsp-02 (regression test: tests/test_case_list_k.py::test_case_e_rsp02_*)
    page = httpx.Response(200, text="<html>sign in</html>", headers={"Content-Type": "text/html"})
    _, client = _client([page])
    with pytest.raises(VerdifaxError, match="could not be read"):
        client.health()


def test_case_e_rsp_08_fewer_batch_results_are_reported():
    # E-rsp-08: since the E-batch-11 fix, a batch answer with fewer results
    # than rows sent is a clear error, never paired by position.
    key = generate_request_key().private_key
    sent: dict[str, Any] = {}

    def answer(request: httpx.Request) -> httpx.Response:
        sent.update(json.loads(request.content))
        return httpx.Response(
            200,
            json={
                "ok": True,
                "total": 3,
                "results": [{"index": 0, "ok": True}, {"index": 1, "ok": False, "error": "x"}],
            },
        )

    _, client = _client([answer], signing_key=key)
    rows = [
        {
            "payload": f"p{i}",
            "program_id": PROGRAM_ID,
            "route_id": ROUTE_ID,
            "registry_record_hash": REGISTRY_RECORD_HASH,
        }
        for i in range(3)
    ]
    with pytest.raises(VerdifaxError, match="2 results for 3 runs"):
        client.execute_batch(rows)
    texts = [row["signed_request"] for row in sent["runs"]]
    assert len(set(texts)) == 3


# ── User agent ───────────────────────────────────────────────────────────────


def test_case_e_ua_03_user_agent_env_set_or_empty(monkeypatch):
    # E-ua-03
    monkeypatch.setenv("VERDIFAX_USER_AGENT", "custom/1")
    assert verdifax.from_env()._http.headers["User-Agent"] == "custom/1"
    monkeypatch.setenv("VERDIFAX_USER_AGENT", "")
    assert (
        verdifax.from_env()._http.headers["User-Agent"] == f"verdifax-python/{verdifax.__version__}"
    )


# ── Client-side validation helpers ───────────────────────────────────────────


@pytest.mark.parametrize(
    "case,value",
    [
        ("E-val-04", "a" * 65),
        ("E-val-05", "g" + "a" * 63),
        ("E-val-05", "Z" + "a" * 63),
        ("E-val-06", ""),
        ("E-val-08", "a" * 63 + "é"),
        ("E-val-08", "a" * 63 + "\n"),
        ("E-val-08", "a" * 64 + "\n"),
    ],
)
def test_case_e_val_04_05_06_08_hex64_refusals(case, value):
    # E-val-04
    # E-val-05
    # E-val-06
    # E-val-08
    with pytest.raises(ValidationError):
        validate_hex64(value, "program_id")


@pytest.mark.parametrize("value", [None, 7, ["a" * 64, "b" * 64]])
def test_case_e_val_07_hex64_not_a_string(value):
    # E-val-07
    with pytest.raises(ValidationError):
        validate_hex64(value, "program_id")  # type: ignore[arg-type]


@pytest.mark.parametrize("value", ["a.b", "a/b", " ~", "x:y", "r" * 256])
def test_case_e_val_09_10_route_id_printable_ascii_accepted(value):
    # E-val-09
    # E-val-10
    validate_route_id(value)


@pytest.mark.parametrize("value", ["a\x00b", "a\nb", "a\tb", "a\x7fb"])
def test_case_e_val_14_route_id_control_character_refused(value):
    # E-val-14
    with pytest.raises(ValidationError):
        validate_route_id(value)


@pytest.mark.parametrize("value", [None, 5])
def test_case_e_val_15_route_id_not_a_string_refused(value):
    # E-val-15
    with pytest.raises(ValidationError):
        validate_route_id(value)  # type: ignore[arg-type]


# ── Path parameter encoding ──────────────────────────────────────────────────


def test_case_e_path_01_02_share_token_is_one_encoded_segment():
    # E-path-01
    # E-path-02
    seen, client = _client([httpx.Response(200, text="{}")], api_key=None)
    client.get_public_bundle_by_token("a b/c")
    client.get_public_bundle_by_token("é")
    assert seen[0].url.raw_path == b"/public/runs/a%20b%2Fc/bundle.json"
    assert seen[1].url.raw_path == b"/public/runs/%C3%A9/bundle.json"


def test_case_e_path_05_customer_ids_never_change_the_route():
    # E-path-05
    seen, client = _client([httpx.Response(200, json=make_execute_response())])
    _execute(client, route_id="../x/y:z", job={"job_id": "..", "step_id": "a:b.c"})
    assert seen[0].url.path == "/execute"
    body = json.loads(seen[0].content)
    assert body["route_id"] == "../x/y:z"
    assert body["job"]["job_id"] == ".."


# ── Python async client ──────────────────────────────────────────────────────


def test_case_e_async_01_async_defaults_match_sync(monkeypatch):
    # E-async-01
    plain = AsyncVerdifaxClient()
    assert plain.base_url == "https://api.verdifax.com"
    assert plain.timeout == 90.0
    assert plain.api_key is None
    assert plain._http._max_retries == 3
    monkeypatch.setenv("VERDIFAX_API_URL", "http://fallback.invalid")
    assert AsyncVerdifaxClient().base_url == "http://fallback.invalid"
    monkeypatch.setenv("VERDIFAX_BASE_URL", "http://first.invalid/")
    monkeypatch.setenv("VERDIFAX_API_KEY", "env-key")
    client = AsyncVerdifaxClient()
    assert client.base_url == "http://first.invalid"
    assert client.api_key == "env-key"
    assert client._http.headers["X-Verdifax-Key"] == "env-key"
    sync = VerdifaxClient()
    assert (sync.base_url, sync.api_key, sync.timeout) == (
        client.base_url,
        client.api_key,
        client.timeout,
    )


async def test_case_e_async_06_sixth_positional_argument_lands_in_the_same_field():
    # E-async-06 (regression test: tests/test_case_list_k.py::test_case_e_async06_positional_order_matches_sync)
    sync_params = list(inspect.signature(VerdifaxClient.attest).parameters)[:8]
    async_params = list(inspect.signature(AsyncVerdifaxClient.attest).parameters)[:8]
    assert sync_params == async_params
    assert sync_params[6] == "reproducibility_context"

    bodies: list[dict[str, Any]] = []

    def answer(request: httpx.Request) -> httpx.Response:
        bodies.append(json.loads(request.content))
        return httpx.Response(200, json=make_execute_response())

    _, sync = _client([answer])
    repro = {"declared": True, "runtime_name": "python"}
    sync.attest("p", PROGRAM_ID, ROUTE_ID, REGISTRY_RECORD_HASH, None, repro)

    async def run() -> None:
        client = AsyncVerdifaxClient(
            base_url="http://mock.invalid", api_key="k", transport=httpx.MockTransport(answer)
        )
        await client.attest("p", PROGRAM_ID, ROUTE_ID, REGISTRY_RECORD_HASH, None, repro)
        await client.close()

    await run()
    assert bodies[0] == bodies[1]
    assert bodies[0]["reproducibility_context"]["runtime_name"] == "python"
    assert "ai_output_text" not in bodies[0]
