"""Case list group e_sdk: findings of the test phase that are now fixed.

Each test first ran, skipped, in a caselist open file, failed there, and
moved here with its fix. Nothing reaches the network: httpx.MockTransport only.
"""

from __future__ import annotations

import json
from typing import Any
from unittest import mock

import httpx
import pytest

import verdifax
from tests.conftest import make_execute_response
from tests.test_jobs import SEED
from tests.test_signing import INPUTS
from verdifax import (
    APIError,
    AsyncVerdifaxClient,
    ValidationError,
    VerdifaxClient,
    VerdifaxError,
    generate_request_key,
    policy_activation_approval,
    request_key_change_preimage,
    request_signature_preimage,
    request_signature_preimage_v2,
    research,
    rule_in_force,
    sign_request,
    sign_request_v2,
    signal_event_hash,
    signoff_preimage,
)


def _handler(seen: list[httpx.Request]):
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={})

    return handler


# E-path-03
@pytest.mark.parametrize("token", [".", ".."])
def test_case_e_path_03_dot_share_token_refused_before_sending(token):
    seen: list[httpx.Request] = []
    client = VerdifaxClient(
        base_url="http://mock.invalid", api_key="k", transport=httpx.MockTransport(_handler(seen))
    )
    calls = [
        lambda: client.get_public_bundle_by_token(token),
        lambda: client.get_public_receipt_by_token(token),
        lambda: client.get_public_signoff_by_token(token),
        lambda: client.download_public_audit_pdf(token, "brief"),
    ]
    for call in calls:
        with pytest.raises(ValidationError, match=r"token cannot be \. or \.\."):
            call()
    assert seen == []


# E-path-03 (async client)
@pytest.mark.parametrize("token", [".", ".."])
async def test_case_e_path_03_async_dot_share_token_refused_before_sending(token):
    seen: list[httpx.Request] = []

    async def run() -> None:
        async with AsyncVerdifaxClient(
            base_url="http://mock.invalid",
            api_key="k",
            transport=httpx.MockTransport(_handler(seen)),
        ) as client:
            for call in (
                client.get_public_bundle_by_token,
                client.get_public_receipt_by_token,
                client.get_public_signoff_by_token,
            ):
                with pytest.raises(ValidationError, match=r"token cannot be \. or \.\."):
                    await call(token)
            with pytest.raises(ValidationError, match=r"token cannot be \. or \.\."):
                await client.download_public_audit_pdf(token, "brief")

    await run()
    assert seen == []


# ── Shared doubles for the fixes below ───────────────────────────────────────

P = "a" * 64
H = "b" * 64
ARGS = dict(program_id=P, route_id="r", registry_record_hash=H)
BODY = {"payload": "hello", "program_id": P, "route_id": "r", "registry_record_hash": H}
RULE_DOCUMENT = json.loads(
    (__import__("pathlib").Path(__file__).parent / "sdk-rule-in-force-vector.json").read_text()
)["cases"][0]["document"]
ENV_NAMES = (
    "VERDIFAX_BASE_URL",
    "VERDIFAX_API_URL",
    "VERDIFAX_API_KEY",
    "VERDIFAX_TIMEOUT_MS",
    "VERDIFAX_USER_AGENT",
    "VERDIFAX_MAX_RETRIES",
)


@pytest.fixture
def clean_env(monkeypatch):
    for name in ENV_NAMES:
        monkeypatch.delenv(name, raising=False)
    return monkeypatch


def _answering(seen: list[httpx.Request], answer: Any):
    """A handler that records each request and gives ``answer``: an
    ``httpx.Response``, a JSON body, or a function of the request."""

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        value = answer(request) if callable(answer) else answer
        return value if isinstance(value, httpx.Response) else httpx.Response(200, json=value)

    return handler


def _sync(seen: list[httpx.Request], answer: Any, **kwargs: Any) -> VerdifaxClient:
    return VerdifaxClient(
        base_url="http://mock.invalid",
        api_key="k",
        retry_base_delay=0,
        transport=httpx.MockTransport(_answering(seen, answer)),
        **kwargs,
    )


def _async(seen: list[httpx.Request], answer: Any, **kwargs: Any) -> AsyncVerdifaxClient:
    return AsyncVerdifaxClient(
        base_url="http://mock.invalid",
        api_key="k",
        retry_base_delay=0,
        transport=httpx.MockTransport(_answering(seen, answer)),
        **kwargs,
    )


# ── Transport and settings ───────────────────────────────────────────────────


# E-err-12
def test_case_e_err_12_html_error_body_leaves_response_body_none():
    seen: list[httpx.Request] = []
    html = httpx.Response(500, text="<html>proxy</html>", headers={"Content-Type": "text/html"})
    with pytest.raises(APIError) as caught:
        _sync(seen, html).health()
    assert caught.value.message == "Internal Server Error"
    assert caught.value.response_body is None


# E-rsp-03
async def test_case_e_rsp_03_empty_2xx_body_is_one_clear_answer():
    seen: list[httpx.Request] = []
    with pytest.raises(VerdifaxError, match="empty body"):
        _sync(seen, httpx.Response(200, content=b"")).health()
    async with _async(seen, httpx.Response(200, content=b"")) as client:
        with pytest.raises(VerdifaxError, match="empty body"):
            await client.health()


# E-bat-06
@pytest.mark.parametrize(
    "rows",
    [
        (dict(BODY) for _ in range(2)),
        dict(BODY),
        "rows",
    ],
    ids=["generator", "mapping", "str"],
)
def test_case_e_bat_06_rows_not_in_a_list_are_refused_clearly(rows):
    seen: list[httpx.Request] = []
    with pytest.raises(ValidationError, match="list of runs"):
        _sync(seen, {"results": []}).execute_batch(rows)  # type: ignore[arg-type]
    assert seen == []


# E-async-07
def test_case_e_async_07_async_client_can_be_built_from_the_environment(clean_env):
    clean_env.setenv("VERDIFAX_TIMEOUT_MS", "1500")
    clean_env.setenv("VERDIFAX_USER_AGENT", "custom-async/1")
    clean_env.setenv("VERDIFAX_MAX_RETRIES", "1")
    clean_env.setenv("VERDIFAX_BASE_URL", "http://env.invalid")
    client = verdifax.async_from_env(api_key="arg-key")
    assert isinstance(client, AsyncVerdifaxClient)
    assert client.timeout == 1.5
    assert client.base_url == "http://env.invalid"
    assert client.api_key == "arg-key"
    assert client._http.headers["User-Agent"] == "custom-async/1"
    assert client._http._max_retries == 1
    assert "async_from_env" in verdifax.__all__


# E-par-05
def test_case_e_par_05_explicit_empty_key_sends_no_key(clean_env):
    clean_env.setenv("VERDIFAX_API_KEY", "env-key")
    seen: list[httpx.Request] = []
    for client in (
        VerdifaxClient(
            base_url="http://mock.invalid",
            api_key="",
            transport=httpx.MockTransport(_answering(seen, {"status": "ok"})),
        ),
    ):
        client.health()
        client.close()
    assert "x-verdifax-key" not in seen[0].headers
    assert AsyncVerdifaxClient(base_url="http://mock.invalid", api_key="").api_key == ""
    # None still reads the environment.
    assert VerdifaxClient(base_url="http://mock.invalid").api_key == "env-key"


# E-par-10
@pytest.mark.parametrize("cls", [VerdifaxClient, AsyncVerdifaxClient])
def test_case_e_par_10_fractional_max_retries_refused(cls):
    with pytest.raises(ValidationError, match="max_retries must be a whole number"):
        cls(base_url="http://127.0.0.1:9", max_retries=1.5)  # type: ignore[arg-type]
    with pytest.raises(ValidationError, match="max_retries"):
        cls(base_url="http://127.0.0.1:9", max_retries="3")  # type: ignore[arg-type]
    assert cls(base_url="http://127.0.0.1:9", max_retries=2.0)._http._max_retries == 2  # type: ignore[arg-type]


# E-par-11
async def test_case_e_par_11_timeout_zero_means_the_default(clean_env):
    seen: list[httpx.Request] = []
    with _sync(seen, {"status": "ok"}, timeout=0) as client:
        assert client.timeout == 90.0
        assert client.health() == {"status": "ok"}
    async with _async(seen, {"status": "ok"}, timeout=0) as client:
        assert client.timeout == 90.0
        assert await client.health() == {"status": "ok"}
    clean_env.setenv("VERDIFAX_TIMEOUT_MS", "0")
    with verdifax.from_env(base_url="http://mock.invalid") as client:
        assert client.timeout == 90.0


# E-par-16
async def test_case_e_par_16_401_and_404_have_their_own_types():
    seen: list[httpx.Request] = []
    for status, error_type in ((401, verdifax.AuthError), (404, verdifax.NotFoundError)):
        assert issubclass(error_type, APIError)

        def answer(request: httpx.Request, status: int = status) -> httpx.Response:
            return httpx.Response(status, json={"error": "nope"})

        with pytest.raises(error_type) as caught:
            _sync(seen, answer).get_stats()
        assert caught.value.status_code == status and caught.value.message == "nope"
        async with _async(seen, answer) as client:
            with pytest.raises(error_type):
                await client.get_stats()
    assert {"AuthError", "NotFoundError"} <= set(verdifax.__all__)


# ── Methods ──────────────────────────────────────────────────────────────────


# E-exec-10
@pytest.mark.parametrize("payload", ["", b""])
async def test_case_e_exec_10_empty_payload_refused_before_sending(payload):
    seen: list[httpx.Request] = []
    with pytest.raises(ValidationError, match="payload"):
        _sync(seen, make_execute_response()).attest(payload, **ARGS)
    with pytest.raises(ValidationError, match="payload"):
        _sync(seen, make_execute_response()).execute(payload, **ARGS)
    async with _async(seen, make_execute_response()) as client:
        with pytest.raises(ValidationError, match="payload"):
            await client.attest(payload, **ARGS)
    assert seen == []


# E-batch-11
@pytest.mark.parametrize(
    "results",
    [
        [{"index": 0, "ok": True}],
        [{"index": 1, "ok": True}, {"index": 0, "ok": True}, {"index": 2, "ok": True}],
        [{"index": 0, "ok": True}, None, {"index": 2, "ok": True}],
        None,
    ],
    ids=["short", "out-of-order", "null-row", "no-results"],
)
async def test_case_e_batch_11_short_or_out_of_order_batch_answer_is_reported(results):
    seen: list[httpx.Request] = []
    answer = {"ok": True, "results": results}
    rows = [{"payload": str(i), **ARGS} for i in range(3)]
    with pytest.raises(VerdifaxError, match="batch"):
        _sync(seen, answer).execute_batch(rows)
    async with _async(seen, answer) as client:
        with pytest.raises(VerdifaxError, match="batch"):
            await client.execute_batch(rows)
    # A full answer in order still reads.
    good = {"ok": True, "results": [{"index": i, "ok": True} for i in range(3)]}
    assert len(_sync(seen, good).execute_batch(rows).results) == 3


# E-runs-38
async def test_case_e_runs_38_report_answer_with_no_report_key_is_a_clear_error():
    seen: list[httpx.Request] = []
    with pytest.raises(VerdifaxError, match="no report object"):
        _sync(seen, {"ok": True}).get_run_report(3)
    async with _async(seen, {"ok": True}) as client:
        with pytest.raises(VerdifaxError, match="no report object"):
            await client.get_run_report(3)
    assert _sync(seen, {"ok": True, "report": {"a": 1}}).get_run_report(3) == {"a": 1}


# E-wh-11
def test_case_e_wh_11_a_listed_webhook_with_no_url_is_a_verdifax_error():
    def answer(request: httpx.Request) -> Any:
        if request.method == "GET":
            return {"ok": True, "webhooks": [{"id": 3, "types": []}]}
        return {"ok": True}

    seen: list[httpx.Request] = []
    with pytest.raises(VerdifaxError, match="no url"):
        _sync(seen, answer, signing_key=SEED).delete_webhook(3, account_id="account-7")
    assert [r.method for r in seen] == ["GET"]


# E-adm-19
async def test_case_e_adm_19_an_erase_answer_with_no_receipt_is_a_clear_error():
    seen: list[httpx.Request] = []
    with pytest.raises(VerdifaxError, match="deletion_receipt"):
        _sync(seen, {"ok": True}).admin_erase(42, "payload", "c" * 64)
    async with _async(seen, {"ok": True}) as client:
        with pytest.raises(VerdifaxError, match="deletion_receipt"):
            await client.admin_erase(42, "payload", "c" * 64)


# E-pol-03 (rule 9: Python refuses an empty document too, as Go and the server do)
async def test_case_e_pol_03_empty_policy_document_refused_before_sending():
    seen: list[httpx.Request] = []
    client = _sync(seen, {"ok": True})
    for upload in (client.upload_policy, client.upload_account_policy):
        with pytest.raises(ValidationError, match="document is required"):
            upload("")
    async with _async(seen, {"ok": True}) as aclient:
        with pytest.raises(ValidationError, match="document is required"):
            await aclient.upload_policy("")
    assert seen == []


# E-acct-16 (Python already refused a blank name; held here)
@pytest.mark.parametrize("name", ["", "   "])
def test_case_e_acct_16_blank_account_key_name_refused_before_sending(name):
    seen: list[httpx.Request] = []
    with pytest.raises(ValidationError, match="name is required"):
        _sync(seen, {"ok": True, "id": 3}).create_account_key(name)
    assert seen == []


# E-mpar-11
def test_case_e_mpar_11_a_batch_row_with_payload_and_payload_text_is_refused():
    seen: list[httpx.Request] = []
    client = _sync(seen, {"ok": True, "results": [{"index": 0, "ok": True}]})
    with pytest.raises(ValidationError, match="not both"):
        client.execute_batch([{"payload": "p", "payload_text": "t", **ARGS}])
    with pytest.raises(ValidationError, match="not both"):
        client.execute_batch([verdifax.ExecuteRequest(payload="cA==", payload_text="t", **ARGS)])
    assert seen == []


# ── Helpers ──────────────────────────────────────────────────────────────────


# E-sign-11 / E-hpar-25
@pytest.mark.parametrize("sign", [sign_request, sign_request_v2], ids=["v1", "v2"])
@pytest.mark.parametrize("program_id", [None, ""], ids=["missing", "empty"])
def test_case_e_sign_11_sign_request_with_no_program_id_names_it(sign, program_id):
    """E-sign-11 / E-hpar-25: signing with program_id missing gives a validation error naming it."""
    raw = generate_request_key().private_key
    body = {k: v for k, v in BODY.items() if k != "program_id"}
    if program_id is not None:
        body["program_id"] = program_id
    with pytest.raises(ValidationError, match="program_id"):
        sign(raw, body)


# E-pre-06 / E-hpar-03
@pytest.mark.parametrize(
    "build",
    [
        lambda: request_signature_preimage("a\x00", "p", "r", "h", "t", "n"),
        lambda: request_signature_preimage("a", "p\x00", "r", "h", "t", "n"),
        lambda: request_signature_preimage_v2("b", "a\x00", "p", "r", "h", "", None, "t", "n"),
        lambda: request_signature_preimage_v2(
            "b", "a", "p", "r", "h", "", {"job_id": "j\x00", "step_id": "s"}, "t", "n"
        ),
        lambda: request_key_change_preimage("k\x00", "t", "n"),
    ],
    ids=["request-v1", "request-v1-program", "request-v2", "request-v2-job", "key-change"],
)
def test_case_e_pre_06_every_nul_joined_preimage_refuses_a_zero_byte(build):
    """E-pre-06 / E-hpar-03 (Python): a NUL-joined preimage given a zero byte is refused."""
    with pytest.raises(ValidationError, match="zero byte"):
        build()


# E-hpar-02
def test_case_e_hpar_02_python_refuses_an_empty_chain_id():
    """E-hpar-02: Go refuses an empty chain_id, so Python does too."""
    raw = generate_request_key().private_key
    with pytest.raises(ValidationError, match="chain_id"):
        policy_activation_approval(raw, "", "a" * 64, "0" * 64)
    assert policy_activation_approval(raw, "api-key-7", "a" * 64, "0" * 64)["signature"]


# E-hpar-04
@pytest.mark.parametrize(
    "args",
    [
        ("c", "zz", {"kind": "record", "run_id": 1, "digest": "d" * 64}, "approve", ""),
        ("c", "a" * 64, {"kind": "record", "run_id": 1, "digest": "d" * 64}, "maybe", ""),
        ("c", "a" * 64, {"kind": "record", "run_id": 1, "digest": "zz"}, "approve", ""),
        ("c", "a" * 64, {"kind": "record", "run_id": 0, "digest": "d" * 64}, "approve", ""),
        ("c", "a" * 64, {"kind": "thing", "run_id": 1, "digest": "d" * 64}, "approve", ""),
        ("c", "a" * 64, {"kind": "record", "run_id": 1, "digest": "d" * 64}, "approve", "zz"),
    ],
    ids=["previous-not-hex", "decision", "digest-not-hex", "run-zero", "kind", "note-hash"],
)
def test_case_e_hpar_04_python_signoff_preimage_makes_the_r_checks(args):
    """E-hpar-04: signoff_preimage field checks are the same in all four (R's checks)."""
    with pytest.raises(ValidationError):
        signoff_preimage(*args, "2026-12-08T00:00:00Z", "0" * 32)


# E-hpar-05
@pytest.mark.parametrize(
    "args",
    [
        ("k", "e" * 64, "account-1", 0, "0" * 64),
        ("k", "zz", "account-1", 1, "0" * 64),
        ("k", "e" * 64, "nobody", 1, "0" * 64),
        ("k", "e" * 64, "account-01", 1, "0" * 64),
        ("k", "e" * 64, "account-1", 1, "zz"),
    ],
    ids=["sequence-zero", "entry-not-hex", "account", "account-leading-zero", "previous-not-hex"],
)
def test_case_e_hpar_05_python_signal_event_hash_makes_the_r_checks(args):
    """E-hpar-05: signal_event_hash checks are R's: hex, account pattern, sequence 1 or more."""
    with pytest.raises(ValidationError):
        signal_event_hash(*args)
    # A kind this SDK does not know still hashes.
    assert len(signal_event_hash("some.future_kind", "e" * 64, "account-1", 1, "0" * 64)) == 64


# E-rif-16
@pytest.mark.parametrize("text", ["{bad", b"[1,"], ids=["str", "bytes"])
def test_case_e_rif_16_history_text_that_does_not_parse_is_a_validation_error(text):
    """E-rif-16: history given as JSON text that does not parse gives a validation error."""
    with pytest.raises(ValidationError, match="policy_history"):
        rule_in_force(RULE_DOCUMENT, text)


# E-env-06
def test_case_e_env_06_an_unreadable_dependency_list_is_left_null():
    """E-env-06: a field that cannot be read is left null, no error (docs research:
    'Auto-detection failures silently leave the field null')."""
    with mock.patch("importlib.metadata.distributions", side_effect=RuntimeError("cannot read")):
        context = research.capture_environment(include_git=False, include_container=False)
    assert context.pinned_dependencies is None


# ── Round 2: Robert's decisions of December 8, 2026 ─────────────────────────


# E-par-06
async def test_case_e_par_06_python_sends_a_keyless_call_and_raises_the_servers_401(clean_env):
    """E-par-06: Python's documented answer (sdk-parity.json notes.missing_api_key): an
    authenticated call with no key is sent with no key header, and the server's 401 is
    raised as AuthError, an APIError. Node and Go refuse before sending."""
    seen: list[httpx.Request] = []

    def answer(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"error": "missing key"})

    client = VerdifaxClient(
        base_url="http://mock.invalid",
        retry_base_delay=0,
        transport=httpx.MockTransport(_answering(seen, answer)),
    )
    with pytest.raises(verdifax.AuthError) as caught:
        client.get_stats()
    assert isinstance(caught.value, APIError) and caught.value.status_code == 401
    async with AsyncVerdifaxClient(
        base_url="http://mock.invalid",
        retry_base_delay=0,
        transport=httpx.MockTransport(_answering(seen, answer)),
    ) as aclient:
        with pytest.raises(verdifax.AuthError):
            await aclient.get_stats()
    assert len(seen) == 2
    assert all("x-verdifax-key" not in request.headers for request in seen)


# E-att-07
def test_case_e_att_07_module_attest_with_no_key_sends_and_raises_the_servers_401(clean_env):
    """E-att-07: verdifax.attest with no key follows E-par-06 in Python: the call is sent
    with no key header and the server's 401 is raised as AuthError. Nothing leaves the
    machine: the transport is replaced."""
    seen: list[httpx.Request] = []

    def handle(self: Any, request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(401, json={"ok": False, "error": "missing key"})

    clean_env.setattr(httpx.HTTPTransport, "handle_request", handle)
    with pytest.raises(verdifax.AuthError) as caught:
        verdifax.attest(
            payload="x",
            base_url="http://127.0.0.1:9",
            program_id="a" * 64,
            route_id="r",
            registry_record_hash="b" * 64,
        )
    assert caught.value.status_code == 401
    assert len(seen) == 1 and "x-verdifax-key" not in seen[0].headers


# ── Webhook deliveries (E-hpar-06 to E-hpar-09) ──────────────────────────────

_WH_KEY = b"k" * 32
_WH_SECRET = "whsec_" + __import__("base64").b64encode(_WH_KEY).decode()
_WH_NOW = 1_765_000_000
_WH_BODY = b'{"id":"msg_1"}'


def _wh_signature(stamp: str, key: bytes = _WH_KEY, message_id: str = "msg_1") -> str:
    import base64
    import hashlib
    import hmac

    mac = hmac.new(
        key, message_id.encode() + b"." + stamp.encode() + b"." + _WH_BODY, hashlib.sha256
    )
    return "v1," + base64.b64encode(mac.digest()).decode()


def _wh_delivery(stamp: str) -> list[tuple[str, str]]:
    return [
        ("webhook-id", "msg_1"),
        ("webhook-timestamp", stamp),
        ("webhook-signature", _wh_signature(stamp)),
    ]


# E-hpar-06
def test_case_e_hpar_06_a_header_repeated_with_the_same_value_is_accepted_two_values_refused():
    good = _wh_delivery(str(_WH_NOW))
    same_id = good + [("Webhook-Id", "msg_1")]
    assert verdifax.verify_webhook(same_id, _WH_BODY, _WH_SECRET, now=_WH_NOW)["id"] == "msg_1"
    same_stamp = good + [("webhook-timestamp", str(_WH_NOW))]
    assert verdifax.verify_webhook(same_stamp, _WH_BODY, _WH_SECRET, now=_WH_NOW)["id"] == "msg_1"
    with pytest.raises(verdifax.WebhookVerificationError, match="two values"):
        verdifax.verify_webhook(good + [("webhook-id", "msg_2")], _WH_BODY, _WH_SECRET, now=_WH_NOW)
    with pytest.raises(verdifax.WebhookVerificationError, match="two values"):
        verdifax.verify_webhook(
            good + [("webhook-timestamp", str(_WH_NOW + 1))], _WH_BODY, _WH_SECRET, now=_WH_NOW
        )


# E-hpar-07
def test_case_e_hpar_07_signature_lines_are_joined_with_a_space():
    import base64

    stamp = str(_WH_NOW)
    wrong = "v1," + base64.b64encode(b"\x00" * 32).decode()
    for lines in ([wrong, _wh_signature(stamp)], [_wh_signature(stamp), wrong]):
        pairs = [("webhook-id", "msg_1"), ("webhook-timestamp", stamp)] + [
            ("webhook-signature", v) for v in lines
        ]
        assert verdifax.verify_webhook(pairs, _WH_BODY, _WH_SECRET, now=_WH_NOW)["id"] == "msg_1"
    # Joined lines still need one matching entry.
    pairs = [
        ("webhook-id", "msg_1"),
        ("webhook-timestamp", stamp),
        ("webhook-signature", wrong),
        ("webhook-signature", wrong),
    ]
    with pytest.raises(verdifax.WebhookVerificationError, match="no v1 signature"):
        verdifax.verify_webhook(pairs, _WH_BODY, _WH_SECRET, now=_WH_NOW)


# E-hpar-08
def test_case_e_hpar_08_a_timestamp_with_leading_zeros_is_read_as_its_number():
    stamp = str(_WH_NOW).zfill(20)
    assert (
        verdifax.verify_webhook(_wh_delivery(stamp), _WH_BODY, _WH_SECRET, now=_WH_NOW)["id"]
        == "msg_1"
    )
    # Still checked against the tolerance.
    late = str(_WH_NOW - 301).zfill(16)
    with pytest.raises(verdifax.WebhookVerificationError, match="seconds from now"):
        verdifax.verify_webhook(_wh_delivery(late), _WH_BODY, _WH_SECRET, now=_WH_NOW)
    # The largest signed 64-bit value is read (then too far from now); one more is refused.
    with pytest.raises(verdifax.WebhookVerificationError, match="seconds from now"):
        verdifax.verify_webhook(
            _wh_delivery("9223372036854775807"), _WH_BODY, _WH_SECRET, now=_WH_NOW
        )
    for big in ("9223372036854775808", "0" + "9" * 25):
        with pytest.raises(verdifax.WebhookVerificationError, match="64-bit"):
            verdifax.verify_webhook(_wh_delivery(big), _WH_BODY, _WH_SECRET, now=_WH_NOW)


# E-hpar-09
def test_case_e_hpar_09_a_secret_without_base64_padding_is_accepted():
    import base64

    for key in (b"k" * 32, b"k" * 31):
        padded = "whsec_" + base64.b64encode(key).decode()
        unpadded = padded.rstrip("=")
        assert unpadded != padded
        stamp = str(_WH_NOW)
        pairs = [
            ("webhook-id", "msg_1"),
            ("webhook-timestamp", stamp),
            ("webhook-signature", _wh_signature(stamp, key)),
        ]
        for secret in (padded, unpadded):
            assert verdifax.verify_webhook(pairs, _WH_BODY, secret, now=_WH_NOW)["id"] == "msg_1"
    # Still refused: no prefix, a character outside base64, a length no base64 has, no key.
    for bad in ("k" * 43, "whsec_abc!", "whsec_" + "a" * 5, "whsec_"):
        with pytest.raises(verdifax.WebhookVerificationError, match="secret"):
            verdifax.verify_webhook(_wh_delivery(str(_WH_NOW)), _WH_BODY, bad, now=_WH_NOW)


# ── Provider payload bytes (E-hpar-21) ───────────────────────────────────────


# E-hpar-21
def test_case_e_hpar_21_shared_vector_response_as_bytes():
    import hashlib

    from tests.test_final import VECTOR_PAYLOAD, VECTOR_PROMPT, VECTOR_RESPONSE

    fmt = verdifax.format_provider_payload
    assert fmt("anthropic", VECTOR_PROMPT, VECTOR_RESPONSE.encode("utf-8")) == VECTOR_PAYLOAD
    binary = fmt("openai", "p", b"\xff\xfe")
    assert binary == '{"prompt":"p","provider":"openai","response":"base64://4="}'
    assert (
        hashlib.sha256(binary.encode("utf-8")).hexdigest()
        == "7cee95840090079b374e998b0b1ab1b1b38bc5c26322559eafbc1b38ad032015"
    )


# ── A list answer with no total (E-mcp-par-15) ───────────────────────────────


# E-mcp-par-15
async def test_case_e_mcp_par_15_a_runs_page_with_no_total_gives_none():
    seen: list[httpx.Request] = []
    missing = {"ok": True, "runs": [], "limit": 2, "offset": 0}
    real = {"ok": True, "runs": [], "total": 9, "limit": 2, "offset": 0}
    sync_client = _sync(seen, missing)
    for page in (
        sync_client.list_runs(),
        sync_client.search_runs(),
        sync_client.list_account_runs(),
    ):
        assert page.total is None
    async with _async(seen, missing) as client:
        for page in (
            await client.list_runs(),
            await client.search_runs(),
            await client.list_account_runs(),
        ):
            assert page.total is None
    # A real answer always carries total, and reads as before.
    sync_real = _sync(seen, real)
    for page in (sync_real.list_runs(), sync_real.search_runs(), sync_real.list_account_runs()):
        assert page.total == 9
    zero = _sync(seen, {**real, "total": 0}).list_runs()
    assert zero.total == 0


# ── A failed run at a decision stage (E-job-fail-01) ─────────────────────────

# Shapes copied from verdifax-orchestrator internal/api: the generic stage
# failure (server.go, executeResponse with no receipt) and the five sealed
# receipts that fill a job step (handlePEPGDeny, handleCCVHalt,
# handleMACCHalt, handleAivpT4Halt, attestation_gap.go).
_JF_STEP_ARGS = {"payload": "hello", **INPUTS}
_JF_FAILED = "f" * 64


def _jf_ok(n: int) -> httpx.Response:
    digit = str(n)
    return httpx.Response(
        200,
        json={
            **make_execute_response(manifest_hash=digit * 64),
            "run_id": n,
            "record_hash": digit * 64,
        },
    )


def _jf_receipt(clock: str, record_hash: str) -> dict[str, Any]:
    return {
        "envelope_id": "env-1",
        "evaluator_version": "v1",
        clock: "2026-12-08T00:00:00Z",
        "anchor_required": True,
        "hash": record_hash,
    }


def _jf_failure_422() -> httpx.Response:
    return httpx.Response(
        422,
        json={
            "ok": False,
            "run_id": 7,
            "duration_ms": 12,
            "error": "stage AIVP_T4: review call failed: upstream timeout",
            "error_stage": "AIVP_T4",
            "record_hash": _JF_FAILED,
        },
    )


def _jf_sealed_422(kind: str, record_hash: str) -> httpx.Response:
    common = {"ok": False, "run_id": 7, "duration_ms": 12, "record_hash": record_hash}
    partial = make_execute_response()["manifest"]
    bodies = {
        "deny_receipt": {
            **common,
            "error": "PEPG denied: R1",
            "error_stage": "PEPG",
            "deny_receipt": _jf_receipt("deny_clock", record_hash),
            "partial_manifest": partial,
        },
        "ccv_halt_receipt": {
            **common,
            "error": "ccv halted",
            "error_stage": "CCV",
            "ccv_halt_receipt": _jf_receipt("halt_clock", record_hash),
            "partial_manifest": partial,
        },
        "macc_halt_receipt": {
            **common,
            "error": "macc halted",
            "error_stage": "MACC",
            "macc_halt_receipt": _jf_receipt("halt_clock", record_hash),
            "partial_manifest": partial,
        },
        "aivp_t4_halt_receipt": {
            **common,
            "error": "aivp-t4 halted",
            "error_stage": "AIVP_T4",
            "aivp_t4_halt_receipt": _jf_receipt("halt_clock", record_hash),
            "partial_manifest": partial,
            "aivp_trace_text": "the reviewed text",
        },
        "attestation_gap_receipt": {
            **common,
            "error": "ATTESTATION_GAP",
            "error_stage": "PEPG_ADMISSION",
            "attestation_gap_receipt": _jf_receipt("gap_clock", record_hash),
        },
    }
    return httpx.Response(422, json=bodies[kind])


def _jf_scripted(seen: list[httpx.Request], answers: list[httpx.Response]):
    def answer(_: httpx.Request) -> httpx.Response:
        return answers[len(seen) - 1]

    return answer


def _jf_previous(request: httpx.Request) -> list[str]:
    return json.loads(request.content)["job"]["previous_record_hashes"]


# E-job-fail-01
def test_case_e_job_fail_01_a_failed_run_at_a_decision_stage_is_not_a_job_step():
    seen: list[httpx.Request] = []
    answers = [_jf_ok(1), _jf_failure_422(), _jf_ok(2), _jf_ok(3)]
    job = _sync(seen, _jf_scripted(seen, answers)).job("j")
    job.step("read", **_JF_STEP_ARGS)
    with pytest.raises(APIError) as excinfo:
        job.step("score", **_JF_STEP_ARGS)
    assert excinfo.value.status_code == 422
    assert excinfo.value.record_hash == _JF_FAILED
    assert job.record_hashes == {"read": "1" * 64}
    assert excinfo.value.sealed_receipt is None
    # The step stays free: the same step id is sent again and follows read.
    job.step("score", **_JF_STEP_ARGS)
    assert _jf_previous(seen[2]) == ["1" * 64]
    job.step("decide", **_JF_STEP_ARGS)
    assert _jf_previous(seen[3]) == ["2" * 64]
    assert _JF_FAILED not in _jf_previous(seen[3])
    assert job.record_hashes == {"read": "1" * 64, "score": "2" * 64, "decide": "3" * 64}


# E-job-fail-01 (async client)
async def test_case_e_job_fail_01_async_a_failed_run_at_a_decision_stage_is_not_a_job_step():
    seen: list[httpx.Request] = []
    answers = [_jf_ok(1), _jf_failure_422(), _jf_ok(2)]
    async with _async(seen, _jf_scripted(seen, answers)) as client:
        job = client.job("j")
        await job.step("read", **_JF_STEP_ARGS)
        with pytest.raises(APIError):
            await job.step("score", **_JF_STEP_ARGS)
        assert job.record_hashes == {"read": "1" * 64}
        await job.step("decide", **_JF_STEP_ARGS)
    assert _jf_previous(seen[2]) == ["1" * 64]


# E-job-fail-01: every sealed receipt kind fills the step, AIVP_T4 halt included
@pytest.mark.parametrize(
    "kind",
    [
        "aivp_t4_halt_receipt",
        "deny_receipt",
        "ccv_halt_receipt",
        "macc_halt_receipt",
        "attestation_gap_receipt",
    ],
)
def test_case_e_job_fail_01_a_sealed_receipt_is_recorded_as_the_step(kind):
    seen: list[httpx.Request] = []
    sealed = "d" * 64
    answers = [_jf_ok(1), _jf_sealed_422(kind, sealed), _jf_ok(2)]
    job = _sync(seen, _jf_scripted(seen, answers)).job("j")
    job.step("read", **_JF_STEP_ARGS)
    with pytest.raises(APIError) as excinfo:
        job.step("score", **_JF_STEP_ARGS)
    assert job.record_hashes == {"read": "1" * 64, "score": sealed}
    assert excinfo.value.sealed_receipt == kind
    job.step("decide", **_JF_STEP_ARGS)
    assert _jf_previous(seen[2]) == [sealed]


# E-job-fail-01 (async client): a sealed receipt is recorded
async def test_case_e_job_fail_01_async_a_sealed_receipt_is_recorded_as_the_step():
    seen: list[httpx.Request] = []
    sealed = "d" * 64
    answers = [_jf_sealed_422("aivp_t4_halt_receipt", sealed), _jf_ok(2)]
    async with _async(seen, _jf_scripted(seen, answers)) as client:
        job = client.job("j")
        with pytest.raises(APIError):
            await job.step("score", **_JF_STEP_ARGS)
        await job.step("decide", **_JF_STEP_ARGS)
    assert job.record_hashes == {"score": sealed, "decide": "2" * 64}
    assert _jf_previous(seen[1]) == [sealed]


def _jf_unstored_deny_422(run_id: Any) -> httpx.Response:
    """A deny whose store write failed: the receipt is sent, but no run was
    stored, so run_id is 0 (server.go handlePEPGDeny leaves it out, as
    omitempty; the halt handlers send 0)."""
    body = json.loads(_jf_sealed_422("deny_receipt", "d" * 64).content)
    if run_id is None:
        del body["run_id"]
    else:
        body["run_id"] = run_id
    return httpx.Response(422, json=body)


# E-job-fail-01: a receipt that was not stored (run_id 0 or missing) is not a step
@pytest.mark.parametrize("run_id", [0, None])
def test_case_e_job_fail_01_an_unstored_receipt_is_not_a_job_step(run_id):
    seen: list[httpx.Request] = []
    answers = [_jf_ok(1), _jf_unstored_deny_422(run_id), _jf_ok(2)]
    job = _sync(seen, _jf_scripted(seen, answers)).job("j")
    job.step("read", **_JF_STEP_ARGS)
    with pytest.raises(APIError) as excinfo:
        job.step("score", **_JF_STEP_ARGS)
    assert job.record_hashes == {"read": "1" * 64}
    assert excinfo.value.sealed_receipt == "deny_receipt"
    # The step stays free: the same step id is sent again and follows read.
    job.step("score", **_JF_STEP_ARGS)
    assert _jf_previous(seen[2]) == ["1" * 64]
    assert job.record_hashes == {"read": "1" * 64, "score": "2" * 64}
