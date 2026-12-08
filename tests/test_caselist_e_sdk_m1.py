"""Case list group e_sdk, part m1: SDK methods for execute, batch,
verify-determinism, the job helper, and runs and records.

Each test is named after its case ID and checks the "Right answer" column of
business-records/case-list/E-sdks-connector-cli.md against the working tree.
Nothing reaches the network: httpx.MockTransport only.
"""

from __future__ import annotations

import base64
import inspect
import json
from typing import Any, Callable, Optional

import httpx
import pytest

from tests.conftest import make_execute_response
from verdifax import (
    APIError,
    AsyncVerdifaxClient,
    AttestedContext,
    StageError,
    ValidationError,
    VerdifaxClient,
    VerdifaxError,
)
from verdifax.exceptions import ConnectionError as VerdifaxConnectionError

P = "a" * 64
R = "b" * 64
ARGS = dict(program_id=P, route_id="r", registry_record_hash=R)
SEED = bytes(range(32))
Handler = Callable[[httpx.Request], httpx.Response]

DETERMINISM_REFUSED_BOTH = {
    "ok": True,
    "deterministic": True,
    "first": {
        "run_id": 1,
        "manifest_hash": "c" * 64,
        "duration_ms": 1,
        "status": "pepg_deny",
        "receipt": {"fired_rule_id": "r1", "n": 9007199254740993},
    },
    "second": {
        "run_id": 2,
        "manifest_hash": "c" * 64,
        "duration_ms": 1,
        "status": "pepg_deny",
        "receipt": {"fired_rule_id": "r1", "n": 9007199254740993},
    },
    "diff": {"differs": False, "manifest_hash_differs": False, "bundle_hash_differs": False},
}


def esdk_m1_client(handler: Handler, **kw: Any) -> VerdifaxClient:
    return VerdifaxClient(
        base_url="http://test.invalid",
        api_key="k",
        transport=httpx.MockTransport(handler),
        retry_base_delay=0,
        **kw,
    )


def esdk_m1_aclient(handler: Handler, **kw: Any) -> AsyncVerdifaxClient:
    return AsyncVerdifaxClient(
        base_url="http://test.invalid",
        api_key="k",
        transport=httpx.MockTransport(handler),
        retry_base_delay=0,
        **kw,
    )


def esdk_m1_recorder(
    seen: list[httpx.Request],
    status: int = 200,
    body: Any = None,
    headers: Optional[dict[str, str]] = None,
    content: Optional[bytes] = None,
) -> Handler:
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if content is not None:
            return httpx.Response(status, content=content, headers=headers or {})
        return httpx.Response(
            status, json=make_execute_response() if body is None else body, headers=headers or {}
        )

    return handler


def esdk_m1_body(request: httpx.Request) -> dict[str, Any]:
    return json.loads(request.content)


# E-exec-04
def test_case_e_exec_04_route_id_256_printable_and_dots_slashes_spaces_sent_unchanged():
    for route in ("~" * 256, "a.b/c d.e/f g", " !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"[:256]):
        seen: list[httpx.Request] = []
        esdk_m1_client(esdk_m1_recorder(seen)).attest(
            "x", program_id=P, route_id=route, registry_record_hash=R
        )
        assert esdk_m1_body(seen[0])["route_id"] == route
    with pytest.raises(ValidationError):
        esdk_m1_client(esdk_m1_recorder([])).attest(
            "x", program_id=P, route_id="a" * 257, registry_record_hash=R
        )


# E-exec-08 (reference value for R: Python's unwrapped base64 of 102 bytes)
def test_case_e_exec_08_binary_payload_is_one_line_of_standard_base64():
    data = bytes([0xFF, 0xFE, 0x00]) + bytes(range(1, 100))
    seen: list[httpx.Request] = []
    esdk_m1_client(esdk_m1_recorder(seen)).attest(data, **ARGS)
    sent = esdk_m1_body(seen[0])
    assert sent["payload"] == base64.b64encode(data).decode("ascii")
    assert "\n" not in sent["payload"]
    assert "payload_text" not in sent


# E-exec-09
def test_case_e_exec_09_utf8_bytes_with_a_zero_byte_go_as_payload_text():
    seen: list[httpx.Request] = []
    esdk_m1_client(esdk_m1_recorder(seen)).attest(b"hi\x00!", **ARGS)
    assert b'"payload_text":"hi\\u0000!"' in seen[0].content.replace(b" ", b"")
    assert "payload" not in esdk_m1_body(seen[0])


# E-exec-14
def test_case_e_exec_14_empty_ai_output_text_is_left_out():
    seen: list[httpx.Request] = []
    esdk_m1_client(esdk_m1_recorder(seen)).attest("x", ai_output_text="", **ARGS)
    assert "ai_output_text" not in esdk_m1_body(seen[0])


# E-exec-17
def test_case_e_exec_17_empty_attested_context_is_sent_as_attested_false():
    for ctx in (AttestedContext(), AttestedContext(actor_id="", model_name="")):
        seen: list[httpx.Request] = []
        esdk_m1_client(esdk_m1_recorder(seen)).attest("x", attested_context=ctx, **ARGS)
        assert esdk_m1_body(seen[0])["attested_context"]["attested"] is False


# E-exec-18
def test_case_e_exec_18_attested_context_typo_mapping_refused_before_sending():
    seen: list[httpx.Request] = []
    c = esdk_m1_client(esdk_m1_recorder(seen))
    with pytest.raises(ValidationError):
        c.attest("x", attested_context={"actor_idd": "a"}, **ARGS)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        c.execute_batch([{"payload_text": "x", **ARGS, "attested_context": {"actor_idd": "a"}}])
    with pytest.raises(ValidationError):
        AttestedContext(actor_idd="a")  # type: ignore[call-arg]
    assert seen == []


# E-exec-19 (regression test: tests/test_case_list_k.py::test_case_e_exec19_dict_attested_context_is_validation_error)
def test_case_e_exec_19_dict_attested_context_is_validation_error():
    seen: list[httpx.Request] = []
    c = esdk_m1_client(esdk_m1_recorder(seen))
    for method in (c.attest, c.execute):
        with pytest.raises(ValidationError):
            method("x", attested_context={"actor_id": "a"}, **ARGS)  # type: ignore[arg-type]
    assert seen == []


# E-exec-29
def test_case_e_exec_29_job_hash_lists_over_server_limits_are_not_checked_on_the_client():
    previous = [f"{i:064x}" for i in range(65)]
    external = [f"{i:064x}" for i in range(17)] + ["not-hex"]
    seen: list[httpx.Request] = []
    esdk_m1_client(esdk_m1_recorder(seen)).attest(
        "x",
        job={
            "job_id": "j",
            "step_id": "s",
            "previous_record_hashes": previous,
            "external_previous": external,
        },
        **ARGS,
    )
    job = esdk_m1_body(seen[0])["job"]
    assert len(job["previous_record_hashes"]) == 65
    assert "not-hex" in job["external_previous"] and len(job["external_previous"]) == 18


# E-exec-35
def test_case_e_exec_35_mfa_false_and_session_age_zero_are_sent():
    seen: list[httpx.Request] = []
    esdk_m1_client(esdk_m1_recorder(seen)).attest(
        "x",
        attested_context=AttestedContext(actor_id="u1"),
        policy_context={"mfa_satisfied": False, "session_age_seconds": 0},
        **ARGS,
    )
    pc = esdk_m1_body(seen[0])["policy_context"]
    assert pc["mfa_satisfied"] is False and pc["session_age_seconds"] == 0


# E-exec-38
def test_case_e_exec_38_policy_hash_409_is_api_error_with_signed_text_not_retried():
    seen: list[httpx.Request] = []
    handler = esdk_m1_recorder(seen, 409, {"ok": False, "error": "another policy is active"})
    with pytest.raises(APIError) as info:
        esdk_m1_client(handler, signing_key=SEED).attest("x", expected_policy_hash="c" * 64, **ARGS)
    assert not isinstance(info.value, StageError)
    assert info.value.status_code == 409
    assert info.value.signed_request == esdk_m1_body(seen[0])["signed_request"]
    assert len(seen) == 1


# E-exec-40
def test_case_e_exec_40_python_attest_has_no_request_signature_argument():
    assert "request_signature" not in inspect.signature(VerdifaxClient.attest).parameters
    assert "request_signature" not in inspect.signature(AsyncVerdifaxClient.attest).parameters
    with pytest.raises(TypeError):
        esdk_m1_client(esdk_m1_recorder([])).attest(
            "x", request_signature={"version": 1}, **ARGS  # type: ignore[call-arg]
        )


# E-exec-44
def test_case_e_exec_44_success_with_no_manifest_raises_api_error_with_signed_text():
    seen: list[httpx.Request] = []
    handler = esdk_m1_recorder(seen, 200, {"ok": True})
    with pytest.raises(APIError) as info:
        esdk_m1_client(handler, signing_key=SEED).attest("x", **ARGS)
    assert "API response missing 'manifest'" in str(info.value)
    assert info.value.signed_request == esdk_m1_body(seen[0])["signed_request"]


# E-exec-45
@pytest.mark.parametrize(
    "exc", [httpx.ReadTimeout("timed out"), httpx.RemoteProtocolError("connection dropped")]
)
def test_case_e_exec_45_timeout_on_signed_execute_not_retried_and_no_signed_text(exc):
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        raise exc

    with pytest.raises(VerdifaxConnectionError) as info:
        esdk_m1_client(handler, signing_key=SEED, max_retries=3).attest("x", **ARGS)
    assert len(calls) == 1
    assert getattr(info.value, "signed_request", None) is None


# E-exec-50
def test_case_e_exec_50_provider_helper_empty_response_refused_before_sending():
    seen: list[httpx.Request] = []
    c = esdk_m1_client(esdk_m1_recorder(seen))
    for method in (c.attest_claude_response, c.attest_openai_response):
        for empty in ("", b""):
            with pytest.raises(ValidationError):
                method("prompt", empty, **ARGS)
    assert seen == []


# E-exec-51
def test_case_e_exec_51_provider_helper_text_with_no_utf8_form_refused():
    seen: list[httpx.Request] = []
    c = esdk_m1_client(esdk_m1_recorder(seen))
    with pytest.raises(ValidationError):
        c.attest_claude_response("prompt", "lone \ud800 surrogate", **ARGS)
    with pytest.raises(ValidationError):
        c.attest_openai_response("lone \udfff", "answer", **ARGS)
    assert seen == []


# E-exec-52 (regression test: tests/test_case_list_k.py::test_case_e_exec52_govern_non_utf8_is_validation_error)
def test_case_e_exec_52_govern_non_utf8_bytes_is_validation_error():
    seen: list[httpx.Request] = []
    with pytest.raises(ValidationError):
        esdk_m1_client(esdk_m1_recorder(seen)).attest_claude_response(
            "p", b"\xff\xfe", govern=True, **ARGS
        )
    assert seen == []


# E-batch-09
def test_case_e_batch_09_policy_refused_row_has_ok_false_and_deny_receipt():
    answer = {
        "ok": True,
        "total": 2,
        "successful": 1,
        "failed": 1,
        "results": [
            {"index": 0, "ok": True, "run_id": 1, "manifest": {"ManifestHash": "a" * 64}},
            {
                "index": 1,
                "ok": False,
                "run_id": 2,
                "error": "policy denied",
                "error_stage": "PEPG",
                "deny_receipt": {"fired_rule_id": "r1"},
            },
        ],
    }
    seen: list[httpx.Request] = []
    out = esdk_m1_client(esdk_m1_recorder(seen, 200, answer)).execute_batch(
        [{"payload": "a", **ARGS}, {"payload": "b", **ARGS}]
    )
    assert out.results[0].ok is True and out.results[0].manifest == {"ManifestHash": "a" * 64}
    assert out.results[1].ok is False
    assert out.results[1].deny_receipt == {"fired_rule_id": "r1"}
    assert out.results[1].error_stage == "PEPG"


# E-batch-12
def test_case_e_batch_12_origin_hash_in_a_batch_row_is_sent_not_refused():
    seen: list[httpx.Request] = []
    row = {
        "payload": "a",
        **ARGS,
        "request_substance": {"origin": {"source_ip_hash": "d" * 64}},
    }
    answer = {"ok": True, "results": [{"index": 0, "ok": False, "error": "origin hash"}]}
    esdk_m1_client(esdk_m1_recorder(seen, 200, answer)).execute_batch([row])
    sent = esdk_m1_body(seen[0])["runs"][0]
    assert sent["request_substance"]["origin"]["source_ip_hash"] == "d" * 64


# E-batch-13
def test_case_e_batch_13_mapping_row_with_empty_ai_output_text_sends_empty_string():
    seen: list[httpx.Request] = []
    answer = {"ok": True, "results": [{"index": 0, "ok": True}]}
    esdk_m1_client(esdk_m1_recorder(seen, 200, answer)).execute_batch(
        [{"payload": "a", "ai_output_text": "", **ARGS}]
    )
    assert esdk_m1_body(seen[0])["runs"][0]["ai_output_text"] == ""


# E-batch-16
@pytest.mark.parametrize("status", [500, 503, 401])
def test_case_e_batch_16_whole_batch_non_2xx_raises_without_signed_text_not_retried(status):
    seen: list[httpx.Request] = []
    handler = esdk_m1_recorder(seen, status, {"ok": False, "error": "boom"})
    with pytest.raises(APIError) as info:
        esdk_m1_client(handler, signing_key=SEED).execute_batch([{"payload": "a", **ARGS}])
    assert info.value.signed_request is None
    assert len(seen) == 1


def test_case_e_batch_16_batch_timeout_not_retried():
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        raise httpx.ReadTimeout("timed out")

    with pytest.raises(VerdifaxConnectionError):
        esdk_m1_client(handler, max_retries=3).execute_batch([{"payload": "a", **ARGS}])
    assert len(calls) == 1


# E-det-02
def test_case_e_det_02_python_determinism_has_no_job_argument():
    for cls in (VerdifaxClient, AsyncVerdifaxClient):
        assert "job" not in inspect.signature(cls.verify_determinism).parameters


# E-det-03
def test_case_e_det_03_refused_on_both_sides_is_deterministic_with_receipts_as_sent():
    seen: list[httpx.Request] = []
    out = esdk_m1_client(esdk_m1_recorder(seen, 200, DETERMINISM_REFUSED_BOTH)).verify_determinism(
        "x", **ARGS
    )
    assert out.deterministic is True
    assert out.first.status == "pepg_deny" and out.second.status == "pepg_deny"
    assert out.first.receipt == {"fired_rule_id": "r1", "n": 9007199254740993}
    assert out.second.receipt == DETERMINISM_REFUSED_BOTH["second"]["receipt"]


# E-det-04
@pytest.mark.parametrize("status", [409, 422])
def test_case_e_det_04_refused_determinism_is_api_error_with_text_not_retried(status):
    seen: list[httpx.Request] = []
    body = {"ok": False, "error": "refused", "record_hash": ""}
    if status == 422:
        body["error_stage"] = "PEPG"
    handler = esdk_m1_recorder(seen, status, body)
    with pytest.raises(APIError) as info:
        esdk_m1_client(handler, signing_key=SEED).verify_determinism("x", **ARGS)
    assert info.value.status_code == status
    assert info.value.signed_request == esdk_m1_body(seen[0])["signed_request"]
    assert info.value.record_hash in (None, "")
    assert len(seen) == 1


# E-det-06
async def test_case_e_det_06_async_determinism_sends_the_same_body_and_checks_as_sync():
    kwargs = dict(
        ai_output_text="answer",
        attested_context=AttestedContext(actor_id="u"),
        request_substance={"prompt": "p"},
        authorization_chain={"a": 1},
        regulatory_scaffolding={"b": 2},
        causal_graph={"c": 3},
        policy_context={"mfa_satisfied": True},
        expected_policy_hash="d" * 64,
    )
    sync_seen: list[httpx.Request] = []
    esdk_m1_client(esdk_m1_recorder(sync_seen, 200, DETERMINISM_REFUSED_BOTH)).verify_determinism(
        "x", **ARGS, **kwargs
    )
    async_seen: list[httpx.Request] = []
    async with esdk_m1_aclient(esdk_m1_recorder(async_seen, 200, DETERMINISM_REFUSED_BOTH)) as c:
        out = await c.verify_determinism("x", **ARGS, **kwargs)
        assert out.deterministic is True
        for bad in (
            dict(program_id="X", route_id="r", registry_record_hash=R),
            dict(program_id=P, route_id="", registry_record_hash=R),
        ):
            with pytest.raises(ValidationError):
                await c.verify_determinism("x", **bad)
        with pytest.raises(ValidationError):
            await c.verify_determinism("x", policy_context={"nope": 1}, **ARGS)
        with pytest.raises(ValidationError):
            await c.verify_determinism(
                "x", request_substance={"origin": {"user_agent_hash": "e" * 64}}, **ARGS
            )
    assert async_seen[0].url.path == sync_seen[0].url.path == "/execute/verify-determinism"
    assert esdk_m1_body(async_seen[0]) == esdk_m1_body(sync_seen[0])
    assert len(async_seen) == 1


# E-mjob-12
def test_case_e_mjob_12_same_step_id_twice_overwrites_the_first_hash():
    answers = iter(["1" * 64, "2" * 64])

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={**make_execute_response(), "record_hash": next(answers)})

    job = esdk_m1_client(handler).job("j")
    job.step("s", payload="a", **ARGS)
    job.step("s", after=[], payload="b", **ARGS)
    assert job.record_hashes == {"s": "2" * 64}


# E-runs-07
def test_case_e_runs_07_empty_allowed_tools_header_gives_empty_list():
    seen: list[httpx.Request] = []
    c = esdk_m1_client(esdk_m1_recorder(seen, 200, {}, headers={"X-Verdifax-Allowed-Tools": ""}))
    assert c.get_allowed_tools() == []


# E-runs-08
@pytest.mark.parametrize("status", [401, 403])
def test_case_e_runs_08_allowed_tools_401_403_is_api_error(status):
    seen: list[httpx.Request] = []
    handler = esdk_m1_recorder(
        seen, status, {"error": "no"}, headers={"X-Verdifax-Allowed-Tools": "verify_record"}
    )
    with pytest.raises(APIError) as info:
        esdk_m1_client(handler).get_allowed_tools()
    assert info.value.status_code == status


# E-runs-11
@pytest.mark.parametrize("limit", [0, -1, 1.5, 501])
def test_case_e_runs_11_list_runs_sends_any_limit_and_the_server_decides(limit):
    seen: list[httpx.Request] = []
    esdk_m1_client(esdk_m1_recorder(seen, 200, {"runs": []})).list_runs(limit=limit)
    assert seen[0].url.params["limit"] == str(limit)


# E-runs-13
def test_case_e_runs_13_list_runs_with_no_runs_gives_what_the_server_sent():
    seen: list[httpx.Request] = []
    out = esdk_m1_client(esdk_m1_recorder(seen, 200, {"total": 0, "runs": []})).list_runs()
    assert out.runs == [] and out.total == 0
    out = esdk_m1_client(esdk_m1_recorder([], 200, {"total": 0})).list_runs()
    assert out.runs == []


# E-runs-15
def test_case_e_runs_15_search_runs_with_no_filters_sends_no_query():
    seen: list[httpx.Request] = []
    esdk_m1_client(esdk_m1_recorder(seen, 200, {"runs": []})).search_runs()
    assert seen[0].url.query == b"" and seen[0].url.path == "/runs/search"


# E-runs-16
def test_case_e_runs_16_search_runs_unreadable_value_400_and_lenient_flag():
    seen: list[httpx.Request] = []
    handler = esdk_m1_recorder(seen, 400, {"error": "status: unknown value"})
    with pytest.raises(APIError) as info:
        esdk_m1_client(handler).search_runs(status="bogus")
    assert info.value.status_code == 400
    assert "lenient" not in seen[0].url.params
    seen2: list[httpx.Request] = []
    esdk_m1_client(esdk_m1_recorder(seen2, 200, {"runs": []})).search_runs(
        status="bogus", lenient=True
    )
    assert seen2[0].url.params["lenient"] == "1" and seen2[0].url.params["status"] == "bogus"


# E-runs-18
def test_case_e_runs_18_get_run_of_another_key_is_404_api_error():
    seen: list[httpx.Request] = []
    with pytest.raises(APIError) as info:
        esdk_m1_client(esdk_m1_recorder(seen, 404, {"error": "run not found"})).get_run(7)
    assert info.value.status_code == 404


# E-runs-23
def test_case_e_runs_23_verify_run_on_a_stage_error_run():
    body = {"ok": True, "verified": False, "reason": "run ended in a stage error"}
    out = esdk_m1_client(esdk_m1_recorder([], 200, body)).verify_run(3)
    assert out.ok is True and out.verified is False and out.reason
    assert not out.recomputed_hash


# E-runs-24
def test_case_e_runs_24_verify_run_404_is_not_found_error():
    with pytest.raises(APIError) as info:
        esdk_m1_client(esdk_m1_recorder([], 404, {"error": "run not found"})).verify_run(3)
    assert info.value.status_code == 404


# E-runs-36
def test_case_e_runs_36_failure_receipt_of_an_old_failed_run_is_404():
    seen: list[httpx.Request] = []
    with pytest.raises(APIError) as info:
        esdk_m1_client(
            esdk_m1_recorder(seen, 404, {"error": "no failure receipt"})
        ).get_failure_receipt(4)
    assert info.value.status_code == 404
    assert seen[0].url.path == "/runs/4/failure-receipt"


# E-runs-41
def test_case_e_runs_41_unknown_report_format_without_fallback_is_400():
    seen: list[httpx.Request] = []
    handler = esdk_m1_recorder(
        seen, 400, {"error": "format must be brief, auditor, legal or comprehensive"}
    )
    with pytest.raises(APIError) as info:
        esdk_m1_client(handler).download_audit_pdf(5, format="poster")
    assert info.value.status_code == 400
    assert "fallback" not in seen[0].url.params


# E-runs-47
@pytest.mark.parametrize("content", [b"<html>sign in</html>", b""])
def test_case_e_runs_47_audit_pdf_bytes_returned_as_sent(content):
    handler = esdk_m1_recorder([], 200, content=content, headers={"Content-Type": "text/html"})
    assert esdk_m1_client(handler).download_audit_pdf(5) == content


# E-runs-51
@pytest.mark.parametrize("body", [{}, {"receipts": []}, {"receipts": None}])
def test_case_e_runs_51_no_deletion_receipts_gives_empty_list(body):
    assert esdk_m1_client(esdk_m1_recorder([], 200, body)).list_deletion_receipts(6) == []


# E-runs-53
def test_case_e_runs_53_export_runs_sends_job_id():
    seen: list[httpx.Request] = []
    esdk_m1_client(esdk_m1_recorder(seen, 200, {"runs": []})).export_runs(job_id="job-1")
    assert seen[0].url.params["job_id"] == "job-1"
    seen2: list[httpx.Request] = []
    handler = esdk_m1_recorder(
        seen2,
        200,
        content=b"run_id\n",
        headers={"X-Verdifax-Total": "0", "X-Verdifax-Truncated": "false"},
    )
    esdk_m1_client(handler).export_runs_csv(job_id="job-1")
    assert seen2[0].url.params["job_id"] == "job-1"


# E-runs-54
def test_case_e_runs_54_export_over_10000_rows_reports_truncated():
    body = {"total": 10001, "returned": 10000, "truncated": True, "runs": []}
    out = esdk_m1_client(esdk_m1_recorder([], 200, body)).export_runs()
    assert out.truncated is True


# E-runs-55
def test_case_e_runs_55_export_with_unparseable_time_is_400():
    seen: list[httpx.Request] = []
    with pytest.raises(APIError) as info:
        esdk_m1_client(esdk_m1_recorder(seen, 400, {"error": "from: bad time"})).export_runs(
            from_="yesterday"
        )
    assert info.value.status_code == 400
    assert seen[0].url.params["from"] == "yesterday"


# E-runs-58
def test_case_e_runs_58_export_csv_truncated_true_is_returned():
    handler = esdk_m1_recorder(
        [],
        200,
        content=b"run_id\n1\n",
        headers={"X-Verdifax-Total": "10001", "X-Verdifax-Truncated": "true"},
    )
    out = esdk_m1_client(handler).export_runs_csv()
    assert out.truncated is True and out.total == 10001


# E-runs-59 (Python reference: a total that is not decimal digits is unreadable)
@pytest.mark.parametrize("total", ["12abc", "1.5", "-5"])
def test_case_e_runs_59_export_total_must_be_digits(total):
    handler = esdk_m1_recorder(
        [],
        200,
        content=b"run_id\n",
        headers={"X-Verdifax-Total": total, "X-Verdifax-Truncated": "false"},
    )
    with pytest.raises(VerdifaxError):
        esdk_m1_client(handler).export_runs_csv()
