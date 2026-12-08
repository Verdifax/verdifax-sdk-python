"""Case list group e_sdk, part m2: SDK methods for publications, accounts and
keys, the account stop, policies, sign-offs, signals, webhooks, summaries,
admin routes and the methods parity gaps.

Each test carries its case ID (business-records/case-list/E-sdks-connector-cli.md)
and checks that row's right answer against the working tree. Requests go to
httpx.MockTransport, so nothing reaches the network.
"""

from __future__ import annotations

import inspect
import json
from typing import Any, Callable, Optional

import httpx
import pytest

from tests.conftest import make_execute_response
from tests.test_jobs import SEED
from tests.test_round64 import FakeServer
from verdifax import (
    APIError,
    AsyncVerdifaxClient,
    ValidationError,
    VerdifaxClient,
    VerdifaxError,
)

P = "a" * 64
R = "b" * 64
H = "c" * 64
ACCOUNT = "account-7"
OWNER_KEY_ID = 12


def esdk_m2_client(
    handler: Callable[[httpx.Request], httpx.Response],
    signing_key: Optional[bytes] = None,
    **kw: Any,
) -> VerdifaxClient:
    return VerdifaxClient(
        base_url="http://test.invalid",
        api_key="k",
        transport=httpx.MockTransport(handler),
        signing_key=signing_key,
        retry_base_delay=0,
        **kw,
    )


def esdk_m2_recorder(
    seen: list[httpx.Request],
    status: int = 200,
    body: Any = None,
    text: Optional[str] = None,
    headers: Optional[dict[str, str]] = None,
) -> Callable[[httpx.Request], httpx.Response]:
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if text is not None:
            return httpx.Response(status, text=text, headers=headers or {})
        return httpx.Response(
            status, json={"ok": True} if body is None else body, headers=headers or {}
        )

    return handler


def esdk_m2_body(request: httpx.Request) -> Any:
    return json.loads(request.content) if request.content else None


# ── API errors the server gives, passed on with their status, never retried ──
# Each row: the server answers one status; the SDK raises APIError with that
# status and the server's message, after exactly one request.

API_ERRORS: list[tuple[str, int, Callable[[VerdifaxClient], Any]]] = [
    # E-pub-04
    ("E-pub-04 publish", 404, lambda c: c.publish_run(42)),
    # E-pub-04
    ("E-pub-04 unpublish", 404, lambda c: c.unpublish_run(42)),
    # E-pub-08
    ("E-pub-08 receipt by token", 404, lambda c: c.get_public_receipt_by_token("0" * 32)),
    # E-pub-08
    ("E-pub-08 bundle by token", 404, lambda c: c.get_public_bundle_by_token("0" * 32)),
    # E-acct-02
    ("E-acct-02 owner key on a run route", 403, lambda c: c.get_run(42)),
    # E-acct-05
    ("E-acct-05 unknown time zone", 400, lambda c: c.set_account_time_zone("Mars/Base")),
    # E-acct-21
    (
        "E-acct-21 allowlists not accepted yet",
        409,
        lambda c: c.create_account_key("agent", allowed_tools=["verify_record"]),
    ),
    # E-acct-26
    ("E-acct-26 register_request_key conflict", 409, lambda c: c.register_request_key()),
    # E-acct-43
    ("E-acct-43 delete_run wrong hash or public", 409, lambda c: c.delete_run(42, H, ACCOUNT)),
    # E-mstop-08
    (
        "E-mstop-08 owner stop already stands",
        409,
        lambda c: c.stop_account(key_id=OWNER_KEY_ID, account_id=ACCOUNT),
    ),
    # E-mstop-10
    (
        "E-mstop-10 member key not granted account_stop",
        403,
        lambda c: c.stop_account(unsigned=True),
    ),
    # E-mstop-14
    (
        "E-mstop-14 resume names another stop",
        409,
        lambda c: c.resume_account(5, key_id=OWNER_KEY_ID, account_id=ACCOUNT),
    ),
    # E-sig-06
    ("E-sig-06 two waits already open", 429, lambda c: c.get_signals(wait=10)),
    # E-wh-06
    (
        "E-wh-06 ten webhooks already",
        409,
        lambda c: c.create_webhook("https://hooks.example.com/v", account_id=ACCOUNT),
    ),
    # E-wh-07
    (
        "E-wh-07 url stored differently",
        400,
        lambda c: c.create_webhook("https://Hooks.Example.com/v", account_id=ACCOUNT),
    ),
    # E-sum-04
    (
        "E-sum-04 too recent",
        422,
        lambda c: c.create_summary("2026-12-07T00:00:00Z", "2026-12-07T23:59:00Z"),
    ),
    # E-sum-04
    (
        "E-sum-04 reversed",
        400,
        lambda c: c.create_summary("2026-12-02T00:00:00Z", "2026-12-01T00:00:00Z"),
    ),
    # E-sum-11
    ("E-sum-11 summary of another account", 404, lambda c: c.get_summary(9)),
    # E-adm-09
    ("E-adm-09 admin delete blocked", 409, lambda c: c.admin_delete_run(42)),
    # E-adm-14
    ("E-adm-14 admin stop blocked", 409, lambda c: c.admin_stop_account(7)),
    # E-adm-16
    ("E-adm-16 admin resume with no Verdifax stop", 409, lambda c: c.admin_resume_account(7, 5)),
    # E-adm-20
    ("E-adm-20 admin erase not its run", 404, lambda c: c.admin_erase(42, "payload", H)),
    # E-adm-20
    ("E-adm-20 admin erase by an owner key", 403, lambda c: c.admin_erase(42, "payload", H)),
]


@pytest.mark.parametrize("case, status, call", API_ERRORS, ids=[c[0] for c in API_ERRORS])
def test_case_e_m2_server_refusals_are_api_errors(case, status, call):
    seen: list[httpx.Request] = []
    message = f"refused for {case}"
    client = esdk_m2_client(
        esdk_m2_recorder(seen, status, {"ok": False, "error": message}),
        signing_key=SEED,
        max_retries=0 if status == 429 else 3,
    )
    with pytest.raises(APIError) as caught:
        call(client)
    assert caught.value.status_code == status
    assert message in str(caught.value)
    assert len(seen) == 1


def test_case_e_sig_06_a_429_is_retried_like_any_get_then_raised():
    # E-sig-06: with the default retries a GET answered 429 is tried again and
    # the caller gets the 429 as an APIError.
    seen: list[httpx.Request] = []
    client = esdk_m2_client(esdk_m2_recorder(seen, 429, {"error": "too many waits"}), max_retries=2)
    with pytest.raises(APIError) as caught:
        client.get_signals(wait=5)
    assert caught.value.status_code == 429
    assert len(seen) == 3


# ── publications ──────────────────────────────────────────────────────────────


def test_case_e_pub_02_publishing_a_public_record_returns_it_as_is():
    # E-pub-02
    seen: list[httpx.Request] = []
    answer = {
        "ok": True,
        "run_id": 42,
        "public": True,
        "publication": None,
        "public_bundle_url": "https://api.example/public/bundles/x",
        "verify_url": "v",
    }
    result = esdk_m2_client(esdk_m2_recorder(seen, 200, answer)).publish_run(42)
    assert result == answer
    assert result["publication"] is None
    assert [(r.method, r.url.path) for r in seen] == [("POST", "/account/runs/42/publish")]


@pytest.mark.parametrize("bad", [0, -1, True, 1.5, "1", None])
def test_case_e_pub_05_publish_with_a_bad_run_id_sends_nothing(bad):
    # E-pub-05
    seen: list[httpx.Request] = []
    client = esdk_m2_client(esdk_m2_recorder(seen))
    with pytest.raises(ValidationError):
        client.publish_run(bad)
    with pytest.raises(ValidationError):
        client.unpublish_run(bad)
    assert seen == []


@pytest.mark.parametrize(
    "method",
    ["get_public_receipt_by_token", "get_public_bundle_by_token", "get_public_signoff_by_token"],
)
def test_case_e_pub_11_an_empty_token_sends_nothing(method):
    # E-pub-11
    seen: list[httpx.Request] = []
    with pytest.raises(ValidationError):
        getattr(esdk_m2_client(esdk_m2_recorder(seen)), method)("")
    assert seen == []


# ── account and keys ──────────────────────────────────────────────────────────


def test_case_e_acct_04_a_time_zone_over_64_characters_sends_nothing():
    # E-acct-04: Python counts characters.
    seen: list[httpx.Request] = []
    client = esdk_m2_client(esdk_m2_recorder(seen, 200, {"ok": True, "time_zone": "x"}))
    with pytest.raises(ValidationError, match="64"):
        client.set_account_time_zone("a" * 65)
    assert seen == []
    client.set_account_time_zone("é" * 64)  # 64 characters, 128 bytes: sent
    assert esdk_m2_body(seen[0]) == {"time_zone": "é" * 64}


def test_case_e_acct_10_a_setting_answer_without_account_change_is_an_error():
    # E-acct-10
    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(200, json={"ok": True, "account_id": ACCOUNT})
        return httpx.Response(
            200, json={"ok": True, "setting": "verdifax-deletion", "value": "blocked"}
        )

    with pytest.raises(VerdifaxError, match="account_change"):
        esdk_m2_client(handler, signing_key=SEED).set_account_setting(
            "verdifax-deletion", "blocked"
        )


@pytest.mark.parametrize(
    "name, expires_at",
    [("", None), ("   ", None), ("agent", 20270101), ("agent", ["2027-01-01"])],
    ids=["empty", "blank", "expires int", "expires list"],
)
def test_case_e_acct_16_create_account_key_refuses_bad_name_or_expiry(name, expires_at):
    # E-acct-16: Python refuses an empty or blank name and a non-string expires_at.
    seen: list[httpx.Request] = []
    with pytest.raises(ValidationError):
        esdk_m2_client(esdk_m2_recorder(seen)).create_account_key(name, expires_at=expires_at)
    assert seen == []


def test_case_e_acct_26_a_409_keeps_the_servers_message_and_is_not_retried():
    # E-acct-26
    seen: list[httpx.Request] = []
    msg = "the request key changed since this change was signed"
    client = esdk_m2_client(esdk_m2_recorder(seen, 409, {"error": msg}), signing_key=SEED)
    with pytest.raises(APIError) as caught:
        client.register_request_key()
    assert caught.value.status_code == 409 and caught.value.message == msg
    assert len(seen) == 1


def test_case_e_acct_31_clear_request_key_without_a_signing_key_sends_no_body():
    # E-acct-31
    seen: list[httpx.Request] = []
    esdk_m2_client(esdk_m2_recorder(seen)).clear_request_key()
    assert seen[0].method == "DELETE"
    assert seen[0].content == b""


def test_case_e_acct_40_account_csv_with_and_without_its_counts():
    # E-acct-40 (as E-runs-56 and E-runs-57, on GET /account/runs/export)
    seen: list[httpx.Request] = []
    text = "run_id,status\n1,completed\n"
    with_counts = esdk_m2_client(
        esdk_m2_recorder(
            seen, 200, text=text, headers={"X-Verdifax-Total": "1", "X-Verdifax-Truncated": "true"}
        )
    ).export_account_runs_csv()
    assert (with_counts.csv, with_counts.total, with_counts.truncated) == (text, 1, True)
    assert seen[0].url.path == "/account/runs/export"
    for headers in (
        {},
        {"X-Verdifax-Total": "1"},
        {"X-Verdifax-Total": "x", "X-Verdifax-Truncated": "false"},
    ):
        with pytest.raises(VerdifaxError, match="export_account_runs"):
            esdk_m2_client(
                esdk_m2_recorder([], 200, text=text, headers=headers)
            ).export_account_runs_csv()


# ── account stop ──────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "kw",
    [{"key_id": 0}, {"key_id": True}, {"account_id": "account-0"}, {"account_id": "7"}],
    ids=str,
)
def test_case_e_mstop_07_and_e_mpar_18_unsigned_stop_checks_key_and_account(kw):
    # E-mstop-07
    # E-mpar-18
    seen: list[httpx.Request] = []
    with pytest.raises(ValidationError):
        esdk_m2_client(esdk_m2_recorder(seen)).stop_account(unsigned=True, **kw)
    assert seen == []


def test_case_e_mstop_13_resume_with_no_owner_stop_sends_nothing():
    # E-mstop-13
    server = FakeServer(holds=[{"holder": "verdifax", "stop_sequence": 5}])
    with pytest.raises(VerdifaxError, match="no owner stop"):
        esdk_m2_client(server, signing_key=SEED).resume_account()
    assert "POST /account/resume" not in server.routes()


def test_case_e_mstop_15_the_owners_resume_lifts_only_the_owners_stop():
    # E-mstop-15: both stops stand; the owner's resume names the owner's hold,
    # never Verdifax's, and the account stays stopped.
    server = FakeServer()  # holds: verdifax at 5, owner at 41
    answer = esdk_m2_client(server, signing_key=SEED).resume_account()
    assert server.body()["lifts_sequence"] == 41
    assert answer["account_stop"]["lifts_sequence"] == 41
    assert answer["account_stop"]["decided_by"] == "owner"


def test_case_e_mstop_17_python_takes_the_first_owner_hold():
    # E-mstop-17: Python takes the first owner hold (Go takes the last).
    holds = [
        {"holder": "owner", "stop_sequence": 30, "scope": {}},
        {"holder": "verdifax", "stop_sequence": 5, "scope": {}},
        {"holder": "owner", "stop_sequence": 41, "scope": {}},
    ]
    server = FakeServer(holds=holds)
    esdk_m2_client(server, signing_key=SEED).resume_account()
    assert server.body()["lifts_sequence"] == 30


# ── policies ──────────────────────────────────────────────────────────────────


def test_case_e_pol_03_python_refuses_unencodable_text():
    # E-pol-03: Python refuses text with no exact UTF-8 bytes.
    seen: list[httpx.Request] = []
    with pytest.raises(ValidationError, match="Unicode"):
        esdk_m2_client(esdk_m2_recorder(seen)).upload_policy("rule \ud800")
    assert seen == []


def test_case_e_pol_08_a_bad_document_hash_sends_nothing():
    # E-pol-08
    seen: list[httpx.Request] = []
    with pytest.raises(ValidationError, match="document_hash"):
        esdk_m2_client(esdk_m2_recorder(seen)).test_policy({}, document_hash="A" * 64)
    assert seen == []


def test_case_e_pol_09_ai_output_declared():
    # E-pol-09: true sends true, false sends nothing, a non-boolean is refused.
    seen: list[httpx.Request] = []
    client = esdk_m2_client(esdk_m2_recorder(seen))
    client.test_policy({"a": 1}, document="d", ai_output_declared=True)
    client.test_policy({"a": 1}, document="d", ai_output_declared=False)
    assert esdk_m2_body(seen[0])["ai_output_declared"] is True
    assert "ai_output_declared" not in esdk_m2_body(seen[1])
    for bad in ("true", 1, None):
        with pytest.raises(ValidationError, match="ai_output_declared"):
            client.test_policy({"a": 1}, document="d", ai_output_declared=bad)
    assert len(seen) == 2


def test_case_e_pol_10_empty_inputs_are_sent_as_an_object():
    # E-pol-10
    seen: list[httpx.Request] = []
    esdk_m2_client(esdk_m2_recorder(seen)).test_policy({}, document="d")
    assert b'"inputs":{}' in seen[0].content


def test_case_e_pol_17_python_raises_on_an_activation_answer_with_none():
    # E-pol-17: Python raises.
    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(
                200,
                json={
                    "ok": True,
                    "chain_id": "key-3",
                    "newest_activation_hash": "0" * 64,
                    "policies": [],
                },
            )
        return httpx.Response(200, json={"ok": True})

    with pytest.raises(VerdifaxError):
        esdk_m2_client(handler).activate_policy(H)


def test_case_e_mpar_13_a_newest_activation_hash_not_hex_sends_nothing():
    # E-mpar-13: Python refuses.
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(
            200,
            json={
                "ok": True,
                "chain_id": "key-3",
                "newest_activation_hash": "z" * 64,
                "policies": [],
            },
        )

    with pytest.raises(VerdifaxError):
        esdk_m2_client(handler, signing_key=SEED).activate_policy(H)
    assert [r.method for r in seen] == ["GET"]


# ── sign-offs ─────────────────────────────────────────────────────────────────


def test_case_e_so_04_the_trimmed_name_is_measured_and_the_whole_name_sent():
    # E-so-04
    seen: list[httpx.Request] = []
    name = "  " + "n" * 200 + "  "
    client = esdk_m2_client(esdk_m2_recorder(seen, 201, {"ok": True, "id": 1}))
    client.register_approver(name, bytes(range(64, 96)))
    assert esdk_m2_body(seen[0])["name"] == name
    with pytest.raises(ValidationError, match="200 bytes"):
        client.register_approver(" " + "n" * 201 + " ", bytes(range(64, 96)))
    assert len(seen) == 1


def test_case_e_so_20_a_run_with_no_signoffs_gives_an_empty_list():
    # E-so-20 (the server sends [] for a run with none)
    seen: list[httpx.Request] = []
    assert esdk_m2_client(esdk_m2_recorder(seen, 200, [])).get_signoffs(42) == []
    assert esdk_m2_client(esdk_m2_recorder(seen, 200, [])).get_signoffs(42, as_owner=True) == []


def test_case_e_so_23_signoff_numbers_past_2_53_are_kept_exactly():
    # E-so-23
    big = 2**53 + 1
    text = '[{"format":"verdifax.signoff.v1","sequence":%d,"run_id":%d}]' % (big, big)
    for call in (lambda c: c.get_signoffs(42), lambda c: c.get_signoff_history()):
        got = call(
            esdk_m2_client(
                esdk_m2_recorder([], 200, text=text, headers={"Content-Type": "application/json"})
            )
        )
        assert got[0]["sequence"] == big and got[0]["run_id"] == big


# ── signals and webhooks ──────────────────────────────────────────────────────


def test_case_e_sig_13_wait_zero_pauses_after_an_empty_page(monkeypatch):
    # E-sig-13
    from tests.test_signals import feed_script, page

    pauses: list[float] = []
    monkeypatch.setattr("verdifax._signals.time.sleep", pauses.append)
    seen: list[httpx.Request] = []
    client = esdk_m2_client(feed_script(seen, [page([], 0), page([1], 0)]))
    assert next(iter(client.follow_signals(wait=0)))["data"]["sequence"] == 1
    assert pauses == [1.0]


def esdk_m2_webhook_server(seen: list[httpx.Request]) -> Callable[[httpx.Request], httpx.Response]:
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"ok": True, "account_id": ACCOUNT})

    return handler


@pytest.mark.parametrize("types", [None, []], ids=["none", "empty"])
def test_case_e_wh_02_and_e_mpar_16_python_sends_types_empty_for_every_kind(types):
    # E-wh-02
    # E-mpar-16
    # The right answer is every kind. Python sends "types": [] for both None
    # and [] (the case list says it leaves types out; the working tree sends
    # []), which the server reads as every kind.
    seen: list[httpx.Request] = []
    client = esdk_m2_client(esdk_m2_webhook_server(seen), signing_key=SEED)
    with pytest.raises(VerdifaxError):  # the stand-in answer carries no webhook record
        client.create_webhook("https://hooks.example.com/v", types=types, account_id=ACCOUNT)
    assert esdk_m2_body(seen[-1])["types"] == []


@pytest.mark.parametrize(
    "url, types",
    [
        ("http://hooks.example.com/v", None),
        ("hooks.example.com", None),
        ("https://hooks.example.com/v", ["run.refused", "run.refused"]),
        ("https://hooks.example.com/v", ["no.such.kind"]),
    ],
    ids=["http", "no scheme", "repeated kind", "unknown kind"],
)
def test_case_e_wh_03_bad_webhook_input_sends_nothing(url, types):
    # E-wh-03
    seen: list[httpx.Request] = []
    with pytest.raises(ValidationError):
        esdk_m2_client(esdk_m2_recorder(seen), signing_key=SEED).create_webhook(
            url, types=types, account_id=ACCOUNT
        )
    assert seen == []


# ── summaries ─────────────────────────────────────────────────────────────────


def test_case_e_sum_08_a_summary_list_answer_with_no_list_is_an_error():
    # E-sum-08
    with pytest.raises(VerdifaxError, match="no summaries list"):
        esdk_m2_client(esdk_m2_recorder([], 200, {"ok": True})).list_summaries()


def test_case_e_sum_13_python_refuses_target_zero():
    # E-sum-13: every SDK but Go refuses 0.
    seen: list[httpx.Request] = []
    with pytest.raises(ValidationError, match="target"):
        esdk_m2_client(esdk_m2_recorder(seen)).get_response_times(
            "2026-12-01T00:00:00Z", "2026-12-02T00:00:00Z", target=0
        )
    assert seen == []


# ── admin ─────────────────────────────────────────────────────────────────────


def test_case_e_adm_04_admin_create_key_name_and_account():
    # E-adm-04: empty refused; blank passes; account_id 0 refused.
    seen: list[httpx.Request] = []
    client = esdk_m2_client(esdk_m2_recorder(seen))
    with pytest.raises(ValidationError):
        client.admin_create_key("")
    with pytest.raises(ValidationError):
        client.admin_create_key("n", account_id=0)
    assert seen == []
    client.admin_create_key("  ")
    assert esdk_m2_body(seen[0]) == {"name": "  "}


def test_case_e_adm_10_python_checks_the_tombstone_only_when_present():
    # E-adm-10
    seen: list[httpx.Request] = []
    assert esdk_m2_client(
        esdk_m2_recorder(seen, 200, {"ok": True, "deleted": True})
    ).admin_delete_run(42) == {"ok": True, "deleted": True}
    with pytest.raises(VerdifaxError):
        esdk_m2_client(
            esdk_m2_recorder(seen, 200, {"ok": True, "run_deletion": "not a tombstone"})
        ).admin_delete_run(42)


@pytest.mark.parametrize(
    "run_id, field_path, ciphertext_hash",
    [(42, "", H), (42, "payload", "z" * 64), (0, "payload", H)],
    ids=["empty field_path", "bad hash", "run_id 0"],
)
def test_case_e_adm_18_admin_erase_refuses_bad_input(run_id, field_path, ciphertext_hash):
    # E-adm-18
    seen: list[httpx.Request] = []
    with pytest.raises(ValidationError):
        esdk_m2_client(esdk_m2_recorder(seen)).admin_erase(run_id, field_path, ciphertext_hash)
    assert seen == []


# ── methods parity gaps ───────────────────────────────────────────────────────


def test_case_e_mpar_01_utf8_bytes_go_as_payload_text():
    # E-mpar-01: Python sends UTF-8 bytes as payload_text.
    seen: list[httpx.Request] = []
    esdk_m2_client(esdk_m2_recorder(seen, 200, make_execute_response())).attest(
        "héllo".encode(), P, "r", R
    )
    body = esdk_m2_body(seen[0])
    assert body["payload_text"] == "héllo" and "payload" not in body


def test_case_e_mpar_02_python_refuses_an_empty_payload_before_sending():
    # E-mpar-02: since the E-exec-10 fix, Python refuses an empty payload
    # before sending, as Node and Go do.
    seen: list[httpx.Request] = []
    with pytest.raises(ValidationError, match="payload"):
        esdk_m2_client(esdk_m2_recorder(seen, 200, make_execute_response())).attest("", P, "r", R)
    assert seen == []


def test_case_e_mpar_03_async_attest_takes_the_same_order_as_sync():
    # E-mpar-03 (SUSPECT, fixed; regression test
    # tests/test_case_list_k.py:test_case_e_mpar03_async_attest_order_matches_async_execute)
    sync = list(inspect.signature(VerdifaxClient.attest).parameters)
    asynchronous = list(inspect.signature(AsyncVerdifaxClient.attest).parameters)
    assert asynchronous == sync
    names = list(inspect.signature(AsyncVerdifaxClient.execute).parameters)
    assert names.index("reproducibility_context") < names.index("ai_output_text")


@pytest.mark.parametrize("bad", [True, 1.5, float("inf"), "7", 0, -3])
def test_case_e_mpar_04_python_refuses_non_integer_run_ids(bad):
    # E-mpar-04
    seen: list[httpx.Request] = []
    with pytest.raises(ValidationError):
        esdk_m2_client(esdk_m2_recorder(seen)).get_run(bad)
    assert seen == []


def test_case_e_mpar_05_python_sends_zero_and_negative_paging_for_the_server():
    # E-mpar-05
    seen: list[httpx.Request] = []
    client = esdk_m2_client(esdk_m2_recorder(seen, 200, {"ok": True, "runs": [], "total": 0}))
    client.list_runs(limit=0, offset=-1)
    client.search_runs(limit=-1, offset=0)
    client.list_attestations(limit=0, offset=-1)
    client.list_account_runs(limit=0, offset=-1)
    assert [dict(r.url.params) for r in seen] == [
        {"limit": "0", "offset": "-1"},
        {"limit": "-1", "offset": "0"},
        {"limit": "0", "offset": "-1"},
        {"limit": "0", "offset": "-1"},
    ]


def test_case_e_mpar_06_python_missing_lists():
    # E-mpar-06: [] for some methods, the raw answer for others.
    def c() -> VerdifaxClient:
        return esdk_m2_client(esdk_m2_recorder([], 200, {"ok": True}))

    assert c().list_runs().runs == []
    assert c().list_deletion_receipts(42) == []
    assert c().admin_list_accounts() == []
    assert c().admin_list_keys() == []
    assert c().list_account_keys() == {"ok": True}
    assert c().list_webhooks() == {"ok": True}


def test_case_e_mpar_07_python_404_on_a_run_read_is_api_error_404():
    # E-mpar-07
    with pytest.raises(APIError) as caught:
        esdk_m2_client(esdk_m2_recorder([], 404, {"error": "run not found"})).get_run(5)
    assert caught.value.status_code == 404


def test_case_e_mpar_08_python_keeps_numbers_past_2_53():
    # E-mpar-08
    big = 2**53 + 1
    text = '{"ok":true,"receipt":{"sequence":%d}}' % big
    got = esdk_m2_client(
        esdk_m2_recorder([], 200, text=text, headers={"Content-Type": "application/json"})
    ).get_deny_receipt(42)
    assert got["receipt"]["sequence"] == big


def test_case_e_mpar_09_python_dict_path_refuses_unknown_attested_context_keys():
    # E-mpar-09: the mapping path (a batch row) refuses an unknown key.
    seen: list[httpx.Request] = []
    row = {
        "payload": "p",
        "program_id": P,
        "route_id": "r",
        "registry_record_hash": R,
        "attested_context": {"no_such_field": "x"},
    }
    with pytest.raises(ValidationError):
        esdk_m2_client(esdk_m2_recorder(seen)).execute_batch([row])
    assert seen == []


def test_case_e_mpar_10_python_refuses_origin_hashes():
    # E-mpar-10: the other SDKs refuse an origin hash in request_substance.
    seen: list[httpx.Request] = []
    with pytest.raises(ValidationError):
        esdk_m2_client(esdk_m2_recorder(seen)).execute(
            "p", P, "r", R, request_substance={"origin": {"source_ip_hash": H}}
        )
    assert seen == []


def test_case_e_mpar_11_python_attest_takes_one_payload():
    # E-mpar-11: Python's attest and execute take a single payload argument.
    for method in (VerdifaxClient.attest, VerdifaxClient.execute):
        names = list(inspect.signature(method).parameters)
        assert "payload" in names and "payload_text" not in names


def test_case_e_mpar_12_python_sends_an_empty_policy_context():
    # E-mpar-12
    seen: list[httpx.Request] = []
    esdk_m2_client(esdk_m2_recorder(seen, 200, make_execute_response())).execute(
        "p", P, "r", R, policy_context={}
    )
    assert esdk_m2_body(seen[0])["policy_context"] == {}


@pytest.mark.parametrize("kw", [{"tier": 5}, {"expires_at": 20270101}], ids=str)
def test_case_e_mpar_15_python_refuses_non_string_tier_and_expiry(kw):
    # E-mpar-15
    seen: list[httpx.Request] = []
    with pytest.raises(ValidationError):
        esdk_m2_client(esdk_m2_recorder(seen)).admin_create_account("n", **kw)
    with pytest.raises(ValidationError):
        esdk_m2_client(esdk_m2_recorder(seen)).create_account_key("n", expires_at=20270101)
    assert seen == []


def test_case_e_mpar_19_routes_the_paid_run_skips_work_locally():
    # E-mpar-19: POST /account/signoffs, GET /account/runs/{id}/signoffs and
    # POST /execute/verify-determinism, each called through the client.
    seen: list[httpx.Request] = []
    esdk_m2_client(esdk_m2_recorder(seen, 200, [])).get_signoffs(42, as_owner=True)
    assert (seen[-1].method, seen[-1].url.path) == ("GET", "/account/runs/42/signoffs")
    try:
        esdk_m2_client(esdk_m2_recorder(seen, 200, {"ok": True})).verify_determinism("p", P, "r", R)
    except Exception:
        pass  # the stand-in answer is not a determinism result
    assert (seen[-1].method, seen[-1].url.path) == ("POST", "/execute/verify-determinism")
    from tests.test_signoffs import NEWEST, SEED as APPROVER_SEED, TARGET, echo_record

    signed, handler = echo_record(
        {("GET", "/account/signoffs/newest"): NEWEST}, "/account/signoffs"
    )
    esdk_m2_client(handler).sign_off(TARGET, "reject", APPROVER_SEED, as_owner=True)
    seen.extend(signed)
    assert ("POST", "/account/signoffs") in [(r.method, r.url.path) for r in seen]


def test_case_e_mpar_22_a_failed_answer_check_returns_no_secret():
    # E-mpar-22: the key was made, but the answer's allowlist differs, so the
    # call raises and returns nothing.
    seen: list[httpx.Request] = []
    client = esdk_m2_client(
        esdk_m2_recorder(
            seen, 200, {"ok": True, "id": 40, "secret": "s", "allowed_tools": ["get_record"]}
        )
    )
    with pytest.raises(VerdifaxError):
        client.create_account_key("agent", allowed_tools=["verify_record"])
    assert len(seen) == 1


@pytest.mark.parametrize("account", ["account-0", "account-01"])
def test_case_e_sum_06_python_refuses_a_head_with_account_0_or_01(account):
    # E-sum-06: Python refuses these labels (Node, Go and R are open findings).
    head = {
        "format": "verdifax.feed-head.v1",
        "account": account,
        "sequence": 4,
        "head_hash": "d" * 64,
        "head_statement_hash": "e" * 64,
        "stated_at": "2026-12-01T00:00:00Z",
    }
    with pytest.raises(VerdifaxError, match="account"):
        esdk_m2_client(esdk_m2_recorder([], 200, head)).get_summary_head(3)
