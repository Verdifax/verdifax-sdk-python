"""Regression tests for the December 7, 2026 case list, group K (SDKs).

Each test is named after its case ID and reproduces the proving probe's
situation. Nothing reaches the network: httpx.MockTransport only.
"""

from __future__ import annotations

import inspect
import json
import math
import time
from typing import Any, Callable
from unittest import mock

import httpx
import pytest

import verdifax
from tests.conftest import make_execute_response
from verdifax import (
    APIError,
    AsyncVerdifaxClient,
    ValidationError,
    VerdifaxClient,
    VerdifaxError,
    cli,
)
from verdifax.section0 import dse_dispatch_hash

P = "a" * 64
R = "b" * 64
ARGS = dict(program_id=P, route_id="r", registry_record_hash=R)
Handler = Callable[[httpx.Request], httpx.Response]


def client(handler: Handler, **kw: Any) -> VerdifaxClient:
    return VerdifaxClient(
        base_url="http://test.invalid",
        api_key="k",
        transport=httpx.MockTransport(handler),
        **kw,
    )


def aclient(handler: Handler, **kw: Any) -> AsyncVerdifaxClient:
    return AsyncVerdifaxClient(
        base_url="http://test.invalid",
        api_key="k",
        transport=httpx.MockTransport(handler),
        **kw,
    )


def ok(_: httpx.Request) -> httpx.Response:
    return httpx.Response(200, json=make_execute_response())


# ── C-jobsdk-06 ────────────────────────────────────────────────────────────


def _failed_step_answers(seen: list[dict[str, Any]]) -> Handler:
    answers = [
        httpx.Response(200, json={**make_execute_response(), "record_hash": "1" * 64}),
        httpx.Response(
            422,
            json={
                "ok": False,
                "run_id": 9,
                "error": "complete-record anchor could not be made",
                "error_stage": "BUNDLE_ANCHOR",
                "record_hash": "f" * 64,
            },
        ),
        httpx.Response(200, json={**make_execute_response(), "record_hash": "3" * 64}),
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(request.content))
        return answers[len(seen) - 1]

    return handler


def test_case_c_jobsdk06_failed_step_not_recorded():
    seen: list[dict[str, Any]] = []
    job = client(_failed_step_answers(seen)).job("j")
    job.step("read", payload="a", **ARGS)
    with pytest.raises(APIError) as excinfo:
        job.step("score", payload="b", **ARGS)
    assert excinfo.value.status_code == 422
    assert job.record_hashes == {"read": "1" * 64}
    job.step("decide", payload="c", **ARGS)
    assert seen[2]["job"]["previous_record_hashes"] == ["1" * 64]


async def test_case_c_jobsdk06_failed_step_not_recorded_async():
    seen: list[dict[str, Any]] = []
    async with aclient(_failed_step_answers(seen)) as c:
        job = c.job("j")
        await job.step("read", payload="a", **ARGS)
        with pytest.raises(APIError):
            await job.step("score", payload="b", **ARGS)
        await job.step("decide", payload="c", **ARGS)
    assert job.record_hashes == {"read": "1" * 64, "decide": "3" * 64}
    assert seen[2]["job"]["previous_record_hashes"] == ["1" * 64]


def test_case_c_jobsdk06_a_deny_is_still_recorded():
    seen: list[dict[str, Any]] = []
    answers = [
        httpx.Response(
            422,
            json={
                "ok": False,
                "run_id": 9,
                "error": "denied",
                "error_stage": "PEPG",
                "record_hash": "d" * 64,
                "deny_receipt": {"envelope_id": "env-1", "hash": "d" * 64},
            },
        ),
        httpx.Response(200, json={**make_execute_response(), "record_hash": "2" * 64}),
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(request.content))
        return answers[len(seen) - 1]

    job = client(handler).job("j")
    with pytest.raises(APIError):
        job.step("refused", payload="a", **ARGS)
    assert job.record_hashes == {"refused": "d" * 64}
    job.step("next", payload="b", **ARGS)
    assert seen[1]["job"]["previous_record_hashes"] == ["d" * 64]


# ── E-rt-14 ────────────────────────────────────────────────────────────────


def _rate_limited_then_ok(times: list[float], retry_after: str) -> Handler:
    def handler(_: httpx.Request) -> httpx.Response:
        times.append(time.monotonic())
        if len(times) == 1:
            return httpx.Response(
                429, headers={"Retry-After": retry_after}, json={"error": "rate limit exceeded"}
            )
        return httpx.Response(200, json={"status": "ok"})

    return handler


def test_case_e_rt14_retry_after_is_waited():
    times: list[float] = []
    assert client(_rate_limited_then_ok(times, "1")).health() == {"status": "ok"}
    assert len(times) == 2
    assert times[1] - times[0] >= 1.0, times[1] - times[0]


async def test_case_e_rt14_retry_after_is_waited_async():
    times: list[float] = []
    async with aclient(_rate_limited_then_ok(times, "1")) as c:
        assert await c.health() == {"status": "ok"}
    assert len(times) == 2
    assert times[1] - times[0] >= 1.0, times[1] - times[0]


def test_case_e_rt14_long_retry_after_is_not_retried():
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(429, headers={"Retry-After": "61"}, json={"error": "rate limit"})

    with pytest.raises(APIError) as excinfo:
        client(handler).health()
    assert excinfo.value.status_code == 429
    assert len(seen) == 1


async def test_case_e_rt14_long_retry_after_is_not_retried_async():
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(429, headers={"Retry-After": "61"}, json={"error": "rate limit"})

    async with aclient(handler) as c:
        with pytest.raises(APIError) as excinfo:
            await c.health()
    assert excinfo.value.status_code == 429
    assert len(seen) == 1


# ── E-par-09 and E-to-05 ───────────────────────────────────────────────────


@pytest.mark.parametrize("make", [client, aclient])
@pytest.mark.parametrize("bad", [-1, -0.001, math.nan])
def test_case_e_par09_negative_retry_base_delay_refused(make, bad):
    with pytest.raises(ValidationError, match="retry_base_delay"):
        make(ok, retry_base_delay=bad)
    make(ok, retry_base_delay=0)


@pytest.mark.parametrize("make", [client, aclient])
@pytest.mark.parametrize("bad", [-1, math.nan])
def test_case_e_to05_negative_timeout_refused(make, bad):
    with pytest.raises(ValidationError, match="timeout"):
        make(ok, timeout=bad)


def test_case_e_to05_negative_timeout_from_env_refused(monkeypatch):
    monkeypatch.setenv("VERDIFAX_TIMEOUT_MS", "-1")
    monkeypatch.setenv("VERDIFAX_BASE_URL", "http://test.invalid")
    with pytest.raises(ValidationError, match="timeout"):
        verdifax.from_env()


# ── E-rsp-02 ───────────────────────────────────────────────────────────────

HTML = "<html><body>Sign in to the Wi-Fi</body></html>"


def html(_: httpx.Request) -> httpx.Response:
    return httpx.Response(200, text=HTML, headers={"Content-Type": "text/html"})


def test_case_e_rsp02_a_2xx_that_is_not_json_is_an_sdk_error():
    c = client(html)
    with pytest.raises(VerdifaxError, match="could not be read"):
        c.health()
    with pytest.raises(VerdifaxError, match="could not be read"):
        c.get_run(7)


async def test_case_e_rsp02_a_2xx_that_is_not_json_is_an_sdk_error_async():
    async with aclient(html) as a:
        with pytest.raises(VerdifaxError, match="could not be read"):
            await a.health()
        with pytest.raises(VerdifaxError, match="could not be read"):
            await a.get_run(7)


# ── E-async-06 and E-mpar-03 ───────────────────────────────────────────────


async def test_case_e_async06_positional_order_matches_sync():
    sync_params = list(inspect.signature(VerdifaxClient.attest).parameters)
    async_params = list(inspect.signature(AsyncVerdifaxClient.attest).parameters)
    assert async_params == sync_params

    bodies: dict[str, dict[str, Any]] = {}

    def recorder(name: str) -> Handler:
        def handler(request: httpx.Request) -> httpx.Response:
            bodies[name] = json.loads(request.content)
            return httpx.Response(200, json=make_execute_response())

        return handler

    sixth = {"seed": 42}
    client(recorder("sync")).attest("p", P, "r", R, None, sixth)
    async with aclient(recorder("async")) as a:
        await a.attest("p", P, "r", R, None, sixth)
    assert bodies["async"] == bodies["sync"]
    assert bodies["async"]["reproducibility_context"]["seed"] == 42


def test_case_e_mpar03_async_attest_order_matches_async_execute():
    attest = list(inspect.signature(AsyncVerdifaxClient.attest).parameters)
    execute = list(inspect.signature(AsyncVerdifaxClient.execute).parameters)
    assert attest.index("reproducibility_context") < attest.index("ai_output_text")
    assert execute.index("reproducibility_context") < execute.index("ai_output_text")


# ── E-shadow-05, E-shadow-13, E-shadow-30 ──────────────────────────────────


def shadow_client(handler: Handler):
    real_init = VerdifaxClient.__init__

    def init(self, *a, **kw):
        kw["transport"] = httpx.MockTransport(handler)
        kw.setdefault("api_key", "vfx_test")
        real_init(self, *a, **kw)

    return mock.patch.object(VerdifaxClient, "__init__", init)


def test_case_e_shadow05_csv_not_utf8_is_an_error_line(tmp_path, capsys):
    src = tmp_path / "latin.csv"
    src.write_bytes("name,income\nJos\xe9,41000\n".encode("latin-1"))
    with shadow_client(ok):
        rc = cli.main(["shadow", str(src), "--base-url", "http://test.invalid"])
    assert rc == 2
    err = capsys.readouterr().err
    assert err.startswith("error:") and "UTF-8" in err


def test_case_e_shadow13_long_row_is_a_failed_row(tmp_path, capsys):
    src = tmp_path / "long.csv"
    src.write_text("a,b\n1,2\n3,4,EXTRA\n5,6\n")
    sent: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(json.loads(request.content))
        return httpx.Response(200, json=make_execute_response())

    with shadow_client(handler):
        rc = cli.main(["shadow", str(src), "--base-url", "http://test.invalid"])
    assert rc == 1
    assert len(sent) == 2
    out = capsys.readouterr().out
    assert "done: 2 sealed, 1 failed" in out
    results = src.with_suffix(".csv.verdifax-results.csv").read_text().splitlines()
    assert len(results) == 4
    assert results[2].startswith("1,failed,") and "more cells than the header" in results[2]


def test_case_e_shadow30_progress_counts_rows_processed(tmp_path, capsys):
    src = tmp_path / "fifty.csv"
    src.write_text("a\n" + "".join(f"{i}\n" for i in range(50)))
    count = {"n": 0}

    def handler(_: httpx.Request) -> httpx.Response:
        count["n"] += 1
        if count["n"] % 2 == 0:
            return httpx.Response(400, json={"error": "bad row"})
        return httpx.Response(200, json=make_execute_response())

    with shadow_client(handler):
        cli.main(["shadow", str(src), "--base-url", "http://test.invalid"])
    out = capsys.readouterr().out
    assert "50/50 rows sealed" not in out
    assert "50/50 rows processed (25 sealed, 25 failed)" in out


# ── E-exec-19 ──────────────────────────────────────────────────────────────


@pytest.mark.parametrize("method", ["attest", "execute"])
def test_case_e_exec19_dict_attested_context_is_validation_error(method):
    with pytest.raises(ValidationError, match="attested_context"):
        getattr(client(ok), method)("p", attested_context={"actor_role": "ai_assistant"}, **ARGS)


# ── E-exec-52 ──────────────────────────────────────────────────────────────


def test_case_e_exec52_govern_non_utf8_is_validation_error():
    with pytest.raises(ValidationError, match="UTF-8"):
        client(ok).attest_claude_response("hi", b"\xff\xfe\x00bad", govern=True, **ARGS)


# ── E-s0-06 ────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("field", ["envelope_id", "sequence_id"])
@pytest.mark.parametrize("bad", [None, 7])
def test_case_e_s006_missing_dse_field_refused(field, bad):
    fields: dict[str, Any] = dict(
        envelope_id="env-1", sequence_id="seq-1", program_id=P, registry_record_hash=R
    )
    fields[field] = bad
    with pytest.raises(ValueError, match=field):
        dse_dispatch_hash(**fields)
    # The empty string stays a field, as in the Go SDK.
    fields[field] = ""
    assert len(dse_dispatch_hash(**fields)) == 64


@pytest.mark.parametrize("field", ["envelope_id", "sequence_id"])
@pytest.mark.parametrize("bad", [None, 7])
def test_case_e_s006_refusal_is_caught_by_both_documented_types(field, bad):
    fields: dict[str, Any] = dict(
        envelope_id="env-1", sequence_id="seq-1", program_id=P, registry_record_hash=R
    )
    fields[field] = bad
    # section0 documents ValueError; the errors page documents ValidationError.
    try:
        dse_dispatch_hash(**fields)
    except ValueError as caught:
        assert field in str(caught)
    else:
        pytest.fail("no ValueError")
    try:
        dse_dispatch_hash(**fields)
    except verdifax.ValidationError as caught:
        assert isinstance(caught, verdifax.VerdifaxError)
        assert type(caught) is verdifax.ValidationValueError
    else:
        pytest.fail("no ValidationError")
    # ValidationError's own bases are unchanged.
    assert verdifax.ValidationError.__bases__ == (verdifax.VerdifaxError,)


def test_case_list_k_errors_are_verdifax_errors():
    assert issubclass(ValidationError, VerdifaxError)
    assert issubclass(APIError, VerdifaxError)
