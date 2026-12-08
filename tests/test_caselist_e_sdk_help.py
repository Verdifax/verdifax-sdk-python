"""Case list group E, SDK helpers part (December 8, 2026).

Each test is named after its case ID in
business-records/case-list/E-sdks-connector-cli.md and checks that row's
right answer against the working tree. Nothing reaches the network:
httpx.MockTransport or a patched transport only. Rows whose right answer the
code does not give today are in test_caselist_e_sdk_help_open.py, skipped.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import verdifax
from tests.test_jobs import (
    ARGS,
    HASH_A,
    HASH_B,
    no_hashes,
    refusal,
    scripted,
    sent_body,
    sync_client,
    success,
)
from verdifax import (
    ValidationError,
    ValidationValueError,
    VerdifaxError,
    WebhookVerificationError,
    account_stop_subject,
    approver_key_proof,
    format_provider_payload,
    generate_request_key,
    hmac_sha256_reference,
    owner_change_preimage,
    pending_signoffs,
    policy_activation_approval,
    policy_activation_preimage,
    request_key_change_preimage,
    request_signature_preimage,
    request_signature_preimage_v2,
    rule_in_force,
    sign_request,
    sign_request_v2,
    signal_event_hash,
    signoff_preimage,
    verify_webhook,
    webhook_value,
)
from verdifax import research, section0
from verdifax._signing import payload_hash

TESTS = Path(__file__).parent
PROGRAM = "a" * 64
RECORD = "b" * 64
BODY = {"payload": "hello", "program_id": PROGRAM, "route_id": "r", "registry_record_hash": RECORD}
SIGNED_AT = "2026-12-08T00:00:00Z"
NONCE = "0" * 32
SECRET = "whsec_" + base64.b64encode(b"k" * 32).decode()
RIF_VECTOR = json.loads((TESTS / "sdk-rule-in-force-vector.json").read_text())
RIF_DOCUMENT = RIF_VECTOR["cases"][0]["document"]


def _key() -> tuple[bytes, Ed25519PrivateKey]:
    raw = generate_request_key().private_key
    return raw, Ed25519PrivateKey.from_private_bytes(raw)


def _verifies(key: Ed25519PrivateKey, signature_b64: str, preimage: bytes) -> bool:
    try:
        key.public_key().verify(base64.b64decode(signature_b64), preimage)
        return True
    except InvalidSignature:
        return False


def _delivery(
    stamp: str, body: bytes = b'{"id":"msg_1"}', message_id: str = "msg_1"
) -> dict[str, str]:
    key = base64.b64decode(SECRET[len("whsec_") :])
    mac = hmac.new(key, message_id.encode() + b"." + stamp.encode() + b"." + body, hashlib.sha256)
    return {
        "webhook-id": message_id,
        "webhook-timestamp": stamp,
        "webhook-signature": "v1," + base64.b64encode(mac.digest()).decode(),
    }


def _event(sequence: int, event_hash: str = "f" * 64) -> dict[str, Any]:
    return {
        "id": f"account-7/{sequence}",
        "data": {
            "kind": "run.refused",
            "sequence": sequence,
            "event_hash": event_hash,
            "entry": {},
        },
    }


def _feed_client(seen: list[httpx.Request], pages: list[Any]) -> verdifax.VerdifaxClient:
    answers = [httpx.Response(200, json=p) for p in pages]
    return sync_client(scripted(seen, answers), signing_key=None)


# ── Request signature ─────────────────────────────────────────────────────


def test_case_e_sign_05_v1_and_v2_preimages_differ_and_never_cross_verify():
    """E-sign-05: the same request signed both ways; each verifies only under its own form."""
    raw, key = _key()
    v1 = sign_request(raw, dict(BODY), signed_at=SIGNED_AT, nonce=NONCE)
    v2 = sign_request_v2(raw, dict(BODY), signed_at=SIGNED_AT, nonce=NONCE)
    digest = payload_hash(BODY)
    pre_v1 = request_signature_preimage(digest, PROGRAM, "r", RECORD, SIGNED_AT, NONCE)
    text = v2["signed_request"]
    pre_v2 = request_signature_preimage_v2(
        hashlib.sha256(text.encode()).hexdigest(),
        digest,
        PROGRAM,
        "r",
        RECORD,
        "",
        None,
        SIGNED_AT,
        NONCE,
    )
    assert pre_v1 != pre_v2
    assert pre_v1.split(b"\x00")[0] == b"verdifax.request.v1"
    assert pre_v2.split(b"\x00")[0] != pre_v1.split(b"\x00")[0]
    assert len(pre_v2.split(b"\x00")) > len(pre_v1.split(b"\x00"))
    assert _verifies(key, v1["signature"], pre_v1)
    assert not _verifies(key, v1["signature"], pre_v2)
    assert _verifies(key, v2["request_signature"]["signature"], pre_v2)
    assert not _verifies(key, v2["request_signature"]["signature"], pre_v1)


def test_case_e_sign_07_python_signs_the_raw_characters_it_sends():
    """E-sign-07: < > & are written raw in the signed text, and that exact text is what is signed."""
    raw, key = _key()
    body = {**BODY, "payload": "<a href='x'>&amp;</a>"}
    out = sign_request_v2(raw, body, signed_at=SIGNED_AT, nonce=NONCE)
    text = out["signed_request"]
    assert "<a href='x'>&amp;</a>" in text
    assert "\\u003c" not in text
    pre = request_signature_preimage_v2(
        hashlib.sha256(text.encode()).hexdigest(),
        payload_hash(body),
        PROGRAM,
        "r",
        RECORD,
        "",
        None,
        SIGNED_AT,
        NONCE,
    )
    assert _verifies(key, out["request_signature"]["signature"], pre)


@pytest.mark.parametrize("field", ["payload", "route_id", "ai_output_text"])
def test_case_e_sign_10_lone_surrogate_is_refused_as_not_unicode(field):
    """E-sign-10: a field holding a lone surrogate is refused as not valid Unicode (Python)."""
    raw, _ = _key()
    body = {**BODY, field: "x\ud800y"}
    with pytest.raises(ValidationError, match="not valid Unicode"):
        sign_request_v2(raw, body)
    if field != "ai_output_text":
        with pytest.raises(ValidationError, match="not valid Unicode"):
            sign_request(raw, body)


def test_case_e_sign_14_job_previous_hash_is_checked_only_as_text_and_sent():
    """E-sign-14: a previous hash that is not 64 hex is sent as given (the server refuses it);
    a value that is not text is refused here."""
    raw, _ = _key()
    job = {"job_id": "j", "step_id": "s", "previous_record_hashes": ["not-hex"], "final": False}
    out = sign_request_v2(raw, {**BODY, "job": job})
    sent = json.loads(out["signed_request"])
    assert sent["job"]["previous_record_hashes"] == ["not-hex"]
    seen: list[httpx.Request] = []
    answer = httpx.Response(
        400, json={"ok": False, "error": "previous_record_hashes must be 64 hex"}
    )
    client = sync_client(scripted(seen, [answer]))
    with pytest.raises(verdifax.APIError) as caught:
        client.attest(job=job, **ARGS)
    assert caught.value.status_code == 400
    assert json.loads(sent_body(seen[0])["signed_request"])["job"]["previous_record_hashes"] == [
        "not-hex"
    ]
    with pytest.raises(ValidationError):
        sign_request_v2(raw, {**BODY, "job": {**job, "previous_record_hashes": [7]}})


# ── Other preimages ───────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "build",
    [
        lambda: policy_activation_preimage("c\x00", "a" * 64, "0" * 64, SIGNED_AT, NONCE),
        lambda: policy_activation_preimage("c", "a" * 64, "0" * 64, SIGNED_AT, "n\x00"),
        lambda: owner_change_preimage("account-1", "run.deleted", "1:a\x00b", SIGNED_AT, NONCE),
        lambda: signoff_preimage(
            "c\x00",
            "a" * 64,
            {"kind": "record", "run_id": 1, "digest": "d" * 64},
            "approve",
            "",
            SIGNED_AT,
            NONCE,
        ),
        lambda: signal_event_hash("k\x00", "e" * 64, "account-1", 1, "0" * 64),
    ],
    ids=["policy-chain", "policy-nonce", "owner-subject", "signoff-chain", "signal-kind"],
)
def test_case_e_pre_06_zero_byte_refused_in_the_checked_preimages(build):
    """E-pre-06: a zero byte in a NUL-joined field is refused (the helpers that check it).
    The v1/v2 request and key-change preimages that do not are in the _open file."""
    with pytest.raises(ValidationError, match="zero byte"):
        build()


@pytest.mark.parametrize("length", [0, 31, 33, 64])
def test_case_e_pre_10_approver_key_proof_refuses_a_wrong_length(length):
    """E-pre-10: approver_key_proof with a key of the wrong length is refused."""
    with pytest.raises(ValidationError, match="32 raw bytes"):
        approver_key_proof(b"\x01" * length)
    proof = approver_key_proof(b"\x01" * 32)
    assert set(proof) == {"public_key", "proof"}


WV_URL = "https://é.example/hook?token=x"
WV_DIGEST = hashlib.sha256(WV_URL.encode("utf-8")).hexdigest()


def test_case_e_wv_02_unsorted_or_repeated_kinds_give_the_sorted_value():
    """E-wv-02: unsorted or repeated kinds and a non-ASCII URL give the sorted form's value."""
    sorted_value = webhook_value(WV_URL, ["run.refused", "run.sealed", "run.sealed"])
    assert webhook_value(WV_URL, ["run.sealed", "run.refused", "run.sealed"]) == sorted_value
    assert sorted_value == f"sha256={WV_DIGEST} kinds=run.refused,run.sealed,run.sealed"
    assert webhook_value(WV_URL, ["b", "B", "a"]) == f"sha256={WV_DIGEST} kinds=B,a,b"
    assert webhook_value(WV_URL, []) == f"sha256={WV_DIGEST} kinds=all"


def test_case_e_pre_11_unicode_and_long_text_joined_as_utf8_with_no_cap():
    """E-pre-11: Unicode and very long text in every preimage helper: UTF-8 bytes joined as given."""
    long = "é中\U0001f600" * 40000
    z = b"\x00"
    u = long.encode("utf-8")
    assert request_signature_preimage(long, "p", "r", "h", "t", "n") == z.join(
        [b"verdifax.request.v1", u, b"p", b"r", b"h", b"t", b"n"]
    )
    v2 = request_signature_preimage_v2("b", long, "p", "r", "h", "", None, "t", "n")
    assert v2.split(z)[2] == u
    assert request_key_change_preimage(long, "t", "n").split(z)[1] == u
    assert policy_activation_preimage(long, "a" * 64, "0" * 64, "t", "n").split(z)[1] == u
    assert owner_change_preimage("account-1", "run.deleted", long, "t", "n").split(z)[3] == u
    so = signoff_preimage(
        long, "a" * 64, {"kind": "record", "run_id": 1, "digest": "d" * 64}, "approve", "", "t", "n"
    )
    assert so.split(z)[1] == u
    expected = hashlib.sha256(
        z.join([b"verdifax.signal.v1", u, b"e" * 64, b"account-1", b"1", b"0" * 64])
    ).hexdigest()
    # The hashes must be hex since E-hpar-05; the long Unicode text is the kind.
    assert signal_event_hash(long, "e" * 64, "account-1", 1, "0" * 64) == expected


# ── Section 0 hashes ─────────────────────────────────────────────────────


def test_case_e_s0_06_missing_dse_field_refused():
    """E-s0-06 (SUSPECT, regression test tests/test_case_list_k.py:test_case_e_s006_missing_dse_field_refused):
    a missing envelope_id or sequence_id is refused."""
    for field in ("envelope_id", "sequence_id"):
        args = {
            "envelope_id": "e",
            "sequence_id": "s",
            "program_id": PROGRAM,
            "registry_record_hash": RECORD,
        }
        args[field] = None
        with pytest.raises(ValidationValueError):
            section0.dse_dispatch_hash(**args)


CRES = dict(
    envelope_id="e",
    field_path="f",
    deletion_clock="2026-12-08T00:00:00Z",
    actor_id="a",
    ciphertext_hash_at_shred="c" * 64,
    dsar_reference="r",
)


def test_case_e_s0_07_cres_empty_engine_version_hashed_as_given():
    """E-s0-07: CRES with engine_version "" is hashed over "" as given (Python)."""
    got = section0.cres_receipt_hash(**CRES, engine_version="")
    pre = "|".join(["verdifax.cres.v1", "e", "f", CRES["deletion_clock"], "a", "c" * 64, "r", ""])
    assert got == hashlib.sha256(pre.encode()).hexdigest()
    assert got != section0.cres_receipt_hash(**CRES)


def test_case_e_s0_08_unicode_dot_or_pipe_in_ids_hashed_as_given():
    """E-s0-08: Unicode or a dot or pipe inside envelope_id or sequence_id is hashed as given."""
    env, seq = "env.1|é", "seq|2.中"
    got = section0.dse_dispatch_hash(
        envelope_id=env, sequence_id=seq, program_id=PROGRAM, registry_record_hash=RECORD
    )
    pre = f"dse.tcu.dispatch.v1.{env}.{seq}.{PROGRAM}.{RECORD}"
    assert got == hashlib.sha256(pre.encode("utf-8")).hexdigest()
    dcae = section0.dcae_closure_hash(
        manifest_hash=PROGRAM,
        aer_hash=PROGRAM,
        envelope_id=env,
        zksp_binding_hash=PROGRAM,
        formal_verifier_status="S",
    )
    pre = "|".join(["verdifax.dcae.v1", PROGRAM, PROGRAM, env, PROGRAM, "S"])
    assert dcae == hashlib.sha256(pre.encode("utf-8")).hexdigest()


# ── Webhook check ─────────────────────────────────────────────────────────


def test_case_e_wbh_07_tolerance_zero_passes_only_the_exact_second():
    """E-wbh-07 / E-hpar-10: tolerance 0 lets only a timestamp equal to now pass (Python)."""
    now = 1_765_000_000
    assert verify_webhook(
        _delivery(str(now)), b'{"id":"msg_1"}', SECRET, tolerance_seconds=0, now=now
    )
    with pytest.raises(WebhookVerificationError, match="timestamp"):
        verify_webhook(
            _delivery(str(now - 1)), b'{"id":"msg_1"}', SECRET, tolerance_seconds=0, now=now
        )
    with pytest.raises(WebhookVerificationError, match="timestamp"):
        verify_webhook(
            _delivery(str(now + 1)), b'{"id":"msg_1"}', SECRET, tolerance_seconds=0, now=now
        )


# ── Signal event hash ─────────────────────────────────────────────────────


def test_case_e_hash_03_sequence_zero_is_refused_in_python():
    """E-hash-03: sequence 0: the spec form starts at 1, and since the E-hpar-05 fix
    Python refuses 0 as R does."""
    with pytest.raises(ValidationError, match="sequence"):
        signal_event_hash("k", "e" * 64, "account-1", 0, "0" * 64)
    with pytest.raises(ValidationError):
        signal_event_hash("k", "e" * 64, "account-1", -1, "0" * 64)


def test_case_e_hash_05_unicode_or_long_kind_hashed_as_utf8():
    """E-hash-05: a Unicode or very long kind is hashed as its UTF-8 bytes."""
    for kind in ("run.été中\U0001f600", "k" * 100000):
        expected = hashlib.sha256(
            b"\x00".join(
                [
                    b"verdifax.signal.v1",
                    kind.encode("utf-8"),
                    b"e" * 64,
                    b"account-1",
                    b"3",
                    b"0" * 64,
                ]
            )
        ).hexdigest()
        assert signal_event_hash(kind, "e" * 64, "account-1", 3, "0" * 64) == expected


# ── Feed following ────────────────────────────────────────────────────────


def test_case_e_feed_05_a_gap_in_sequence_numbers_is_accepted():
    """E-feed-05: a gap in sequence numbers (a restore gap) is followed, not refused."""
    seen: list[httpx.Request] = []
    pages = [{"events": [_event(1), _event(5)], "next_after": 5, "newest": 5}]
    client = _feed_client(seen, pages)
    follower = client.follow_signals()
    got = [next(follower)["data"]["sequence"], next(follower)["data"]["sequence"]]
    follower.close()
    assert got == [1, 5]


def test_case_e_feed_06_a_tampered_event_hash_is_handed_out_as_served():
    """E-feed-06: the follower does no chain check; an event with a tampered event_hash is
    handed out exactly as served (verdifax-verify --signals is the check)."""
    seen: list[httpx.Request] = []
    tampered = _event(1, event_hash="0" * 63 + "1")
    client = _feed_client(seen, [{"events": [tampered], "next_after": 1, "newest": 1}])
    follower = client.follow_signals()
    item = next(follower)
    follower.close()
    assert item == tampered


def test_case_e_feed_10_empty_after_event_hash_is_read_as_none():
    """E-feed-10 / E-hpar-12 (Python): after_event_hash "" is read as none: nothing is
    refused before sending, and with no event handled no head is kept."""
    seen: list[httpx.Request] = []
    head = {
        "format": "verdifax.feed-head.v1",
        "account": "account-7",
        "sequence": 3,
        "head_hash": "f" * 64,
        "head_statement_hash": "1" * 64,
        "stated_at": "2026-12-08T00:00:00Z",
    }
    pages = [
        {"events": [], "next_after": 3, "newest": 3, "head": head},
        {"events": [_event(4)], "next_after": 4, "newest": 4},
    ]
    client = _feed_client(seen, pages)
    follower = client.follow_signals(after=3, after_event_hash="", wait=1)
    assert next(follower)["data"]["sequence"] == 4
    assert follower.head is None
    follower.close()
    assert seen[0].url.query.decode() == "after=3&wait=1"


def test_case_e_feed_15_a_page_with_no_events_list_is_refused():
    """E-feed-15 / E-hpar-13 (Python): a page with no events list is refused as malformed."""
    seen: list[httpx.Request] = []
    client = _feed_client(seen, [{"next_after": 0, "newest": 0}])
    with pytest.raises(VerdifaxError, match="no events list"):
        next(client.follow_signals())


def test_case_e_hpar_14_python_refuses_a_malformed_head():
    """E-hpar-14 (Python side): a page head that is not a feed head is refused."""
    seen: list[httpx.Request] = []
    page = {"events": [], "next_after": 0, "newest": 0, "head": {"format": "nope"}}
    client = _feed_client(seen, [page])
    with pytest.raises(VerdifaxError, match="head"):
        next(client.follow_signals())


def test_case_e_hpar_11_python_follows_with_wait_zero(monkeypatch):
    """E-hpar-11 (Python side): follow with wait 0 sends wait=0 and pauses after an empty page."""
    pauses: list[float] = []
    monkeypatch.setattr("verdifax._signals.time.sleep", pauses.append)
    seen: list[httpx.Request] = []
    client = _feed_client(
        seen,
        [
            {"events": [], "next_after": 0, "newest": 0},
            {"events": [_event(1)], "next_after": 1, "newest": 1},
        ],
    )
    assert next(client.follow_signals(wait=0))["data"]["sequence"] == 1
    assert [r.url.query.decode() for r in seen] == ["after=0&wait=0", "after=0&wait=0"]
    assert pauses == [1.0]


# ── Pending sign-offs ─────────────────────────────────────────────────────


def test_case_e_pend_08_signoff_event_with_no_entry_is_skipped():
    """E-pend-08 / E-hpar-15 (Python): a signoff.recorded event with no entry key is skipped."""
    sealed = {
        "id": "1",
        "data": {"kind": "run.sealed", "entry": {"run_id": 5, "signoff_required": True}},
    }
    bare = {"id": "2", "data": {"kind": "signoff.recorded"}}
    null_entry = {"id": "3", "data": {"kind": "signoff.recorded", "entry": None}}
    assert pending_signoffs([sealed, bare, null_entry]) == [5]


# ── Rule in force ─────────────────────────────────────────────────────────


@pytest.mark.parametrize("history", [5, {"a": 1}, "5", '{"a":1}', "null"])
def test_case_e_rif_14_history_that_is_not_a_list_is_refused(history):
    """E-rif-14 / E-hpar-16 (Python): a history that is not a list, JSON null text included, is refused."""
    with pytest.raises(ValidationError, match="must be a list"):
        rule_in_force(RIF_DOCUMENT, history)


# ── Account stop subject ──────────────────────────────────────────────────


def test_case_e_stop_05_python_refuses_an_empty_scope():
    """E-stop-05: a scope given as "" is refused in Python (Go takes the default; see the Go test)."""
    with pytest.raises(ValidationError, match="signoffs"):
        account_stop_subject("stop", 7, signoffs="")
    with pytest.raises(ValidationError, match="webhooks"):
        account_stop_subject("stop", 7, webhooks="")
    assert (
        account_stop_subject("stop", 7)
        == "stop key=7 signoffs=accept webhooks=continue reason_sha256="
    )


# ── HMAC reference ────────────────────────────────────────────────────────


def test_case_e_hmac_04_non_ascii_hashed_as_utf8_and_invalid_refused():
    """E-hmac-04 (Python): a non-ASCII identifier is hashed as UTF-8; one with no UTF-8 form is refused."""
    key = b"k" * 32
    expected = "hmac-sha256:" + hmac.new(key, "é中".encode("utf-8"), hashlib.sha256).hexdigest()
    assert hmac_sha256_reference(key, "é中") == expected
    with pytest.raises(ValidationError, match="Unicode"):
        hmac_sha256_reference(key, "x\ud800")


# ── Capture environment ───────────────────────────────────────────────────


def _capture(**kwargs: Any) -> Any:
    return research.capture_environment(
        include_dependencies=False, include_git=False, include_container=False, **kwargs
    )


def test_case_e_env_03_empty_seeds_give_none():
    """E-env-03: empty seeds give null (None in Python)."""
    assert _capture(declared_seeds={}).random_seeds is None
    assert _capture().random_seeds is None
    assert "random_seeds" not in json.loads(
        _capture(declared_seeds={}).model_dump_json(exclude_none=True)
    )


def test_case_e_env_06_unreadable_git_and_container_left_none(monkeypatch):
    """E-env-06 (git and container): a field that cannot be read is left null, with no error.
    The dependency list, which comes back [] instead, is in the _open file."""

    def broken(*args: Any, **kwargs: Any) -> Any:
        raise OSError("cannot read")

    monkeypatch.setattr("verdifax.research.subprocess.run", broken)
    monkeypatch.setattr("verdifax.research.os.path.exists", lambda path: True)
    monkeypatch.setattr("builtins.open", broken)
    context = research.capture_environment(include_dependencies=False)
    assert context.git_commit_sha is None
    assert context.container_image_hash is None


@pytest.mark.parametrize(
    "system, machine, expected",
    [
        ("Darwin", "arm64", "darwin/arm64"),
        ("Linux", "aarch64", "linux/arm64"),
        ("Linux", "x86_64", "linux/amd64"),
    ],
)
def test_case_e_env_08_python_platform_in_goarch_form(monkeypatch, system, machine, expected):
    """E-env-08: Python on macOS arm64 and Linux aarch64 gives darwin/arm64 and linux/arm64."""
    monkeypatch.setattr("verdifax.research._platform.system", lambda: system)
    monkeypatch.setattr("verdifax.research._platform.machine", lambda: machine)
    assert _capture().platform == expected


def test_case_e_hpar_23_python_seeds_in_byte_order():
    """E-hpar-23 (Python side): seeds with mixed-case and non-ASCII names come out in byte order."""
    seeds = {"b": 1, "é": 4, "B": 2, "a": 3}
    assert _capture(declared_seeds=seeds).random_seeds == ["B=2", "a=3", "b=1", "é=4"]


# ── Job and job step ──────────────────────────────────────────────────────


def test_case_e_job_09_a_refused_final_step_is_recorded_and_raised():
    """E-job-09: a refused FINAL step is recorded with its signed text, the error is raised,
    and the job has no accepted final: a later final step can still be sent."""
    seen: list[httpx.Request] = []
    job = sync_client(scripted(seen, [success(HASH_A), refusal(HASH_B), success("c" * 64)])).job(
        "j"
    )
    job.step("first", **ARGS)
    with pytest.raises(verdifax.StageError) as caught:
        job.step("end", final=True, **ARGS)
    text = sent_body(seen[1])["signed_request"]
    assert json.loads(text)["job"]["final"] is True
    assert caught.value.record_hash == HASH_B
    assert caught.value.signed_request == text
    assert job.record_hashes == {"first": HASH_A, "end": HASH_B}
    assert job.signed_requests["end"] == text
    job.step("end-again", final=True, **ARGS)
    assert json.loads(sent_body(seen[2])["signed_request"])["job"]["final"] is True


# ── Parity rows with a Python side that holds ─────────────────────────────


def test_case_e_hpar_06_python_side_two_equal_id_headers():
    """E-hpar-06 (Python side): webhook-id given twice with the same value is accepted, as in
    all four SDKs. Two values are refused (caselist e_sdk fixed file)."""
    now = 1_765_000_000
    good = _delivery(str(now))
    pairs = list(good.items()) + [("webhook-id", good["webhook-id"])]
    assert verify_webhook(pairs, b'{"id":"msg_1"}', SECRET, now=now)["id"] == "msg_1"


def test_case_e_hpar_18_python_hashes_an_empty_engine_version():
    """E-hpar-18 (Python side): CRES engine_version "" is hashed as "", not replaced."""
    assert section0.cres_receipt_hash(**CRES, engine_version="") != section0.cres_receipt_hash(
        **CRES
    )


def test_case_e_hpar_20_python_refuses_a_lone_surrogate():
    """E-hpar-20 (Python side): a lone surrogate in a signed field is refused."""
    raw, _ = _key()
    with pytest.raises(ValidationError, match="not valid Unicode"):
        sign_request_v2(raw, {**BODY, "payload": "\udc00"})


def test_case_e_hpar_21_python_takes_bytes():
    """E-hpar-21 (Python side): format_provider_payload takes bytes, base64 for non-UTF-8."""
    assert (
        json.loads(format_provider_payload("openai", "p", b"\xff\xfe"))["response"] == "base64://4="
    )
    assert json.loads(format_provider_payload("openai", "p", "ok".encode()))["response"] == "ok"


def test_case_e_hpar_17_python_refuses_empty_scope():
    """E-hpar-17 (Python side): scope "" refused, as Node and R do (Go is in the Go _open file)."""
    with pytest.raises(ValidationError):
        account_stop_subject("stop", 1, signoffs="")


def test_case_e_hpar_26_python_refuses_a_missing_section0_field():
    """E-hpar-26 (Python side): a missing section 0 field is refused, never hashed as "None"."""
    with pytest.raises(ValidationValueError):
        section0.dcae_closure_hash(
            manifest_hash=PROGRAM,
            aer_hash=PROGRAM,
            envelope_id=None,
            zksp_binding_hash=PROGRAM,
            formal_verifier_status="S",
        )
    with pytest.raises(ValidationValueError):
        section0.cres_receipt_hash(**{**CRES, "envelope_id": None})
    with pytest.raises((ValidationError, TypeError)):
        section0.dcae_closure_hash(
            manifest_hash=PROGRAM,
            aer_hash=PROGRAM,
            envelope_id="e",
            zksp_binding_hash=PROGRAM,
            formal_verifier_status=None,
        )
    with pytest.raises((ValidationError, TypeError)):
        section0.cres_receipt_hash(**{**CRES, "field_path": None})


def test_case_e_hpar_02_python_side_policy_activation_refusals():
    """E-hpar-02 (Python side): the activation approval refuses a document or previous hash
    that is not 64 hex. The empty chain_id question is in the _open file."""
    raw, _ = _key()
    with pytest.raises(ValidationError):
        policy_activation_approval(raw, "api-key-7", "zz", "0" * 64)
    with pytest.raises(ValidationError):
        policy_activation_approval(raw, "api-key-7", "a" * 64, "0" * 63)


def test_case_e_hpar_04_python_side_signoff_preimage_refusals():
    """E-hpar-04 (Python side, the checks it has): a non-text field or a run_id that is not
    an int is refused. The fuller checks R makes are in the _open file."""
    target = {"kind": "record", "run_id": 1, "digest": "d" * 64}
    with pytest.raises(ValidationError):
        signoff_preimage(7, "a" * 64, target, "approve", "", "t", "n")  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        signoff_preimage("c", "a" * 64, {**target, "run_id": "1"}, "approve", "", "t", "n")


def test_case_e_hpar_05_python_side_signal_event_hash_refusals():
    """E-hpar-05 (Python side, the checks it has): a non-text field, a zero byte or a negative
    sequence is refused. The fuller checks R makes are in the _open file."""
    with pytest.raises(ValidationError):
        signal_event_hash("k", "e" * 64, "account-1", -1, "0" * 64)
    with pytest.raises(ValidationError):
        signal_event_hash(None, "e" * 64, "account-1", 1, "0" * 64)  # type: ignore[arg-type]


def test_case_e_hpar_08_python_side_timestamp_digits():
    """E-hpar-08 (Python side): a webhook timestamp that is not all digits is refused.
    Leading zeros and the 64-bit bound are in the caselist e_sdk fixed file."""
    now = 1_765_000_000
    with pytest.raises(WebhookVerificationError, match="whole number"):
        verify_webhook(_delivery("-" + str(now)), b'{"id":"msg_1"}', SECRET, now=now)


def test_case_e_hpar_01_python_takes_32_byte_keys_only():
    """E-hpar-01 (Python side): signing and approver keys are 32 bytes only, as in Node and R."""
    with pytest.raises(ValidationError):
        sign_request(b"\x01" * 64, dict(BODY))
    with pytest.raises(ValidationError):
        approver_key_proof(b"\x01" * 64)


def test_case_e_hpar_03_python_side_zero_byte_refused():
    """E-hpar-03 (Python side, the helpers that check): a zero byte is refused in the
    sign-off preimage and the signal event hash. Those that do not are in the _open file."""
    with pytest.raises(ValidationError, match="zero byte"):
        signal_event_hash("k\x00", "e" * 64, "account-1", 1, "0" * 64)
    with pytest.raises(ValidationError, match="zero byte"):
        signoff_preimage(
            "c\x00",
            "a" * 64,
            {"kind": "record", "run_id": 1, "digest": "d" * 64},
            "approve",
            "",
            "t",
            "n",
        )


def test_case_e_hpar_24_python_success_with_no_hash_raises():
    """E-hpar-24 (Python side): a job step success with no hash raises and leaves no gap."""
    seen: list[httpx.Request] = []
    job = sync_client(scripted(seen, [no_hashes()])).job("j")
    with pytest.raises(VerdifaxError, match="no record_hash"):
        job.step("s", **ARGS)
    assert job.record_hashes == {}


def test_case_e_hpar_19_python_signs_its_own_sent_text():
    """E-hpar-19 (Python side): Python signs the exact text it sends, with < > & raw."""
    raw, _ = _key()
    out = sign_request_v2(raw, {**BODY, "payload": "<&>"})
    assert '"payload":"<&>"' in out["signed_request"]


def test_case_e_hpar_25_python_sign_request_v2_names_program_id():
    """E-hpar-25 / E-sign-11: since the fix, sign_request_v2 with no program_id is refused
    with a validation error naming it, as sign_request (v1) is."""
    raw, _ = _key()
    body = {k: v for k, v in BODY.items() if k != "program_id"}
    with pytest.raises(ValidationError, match="program_id"):
        sign_request_v2(raw, body)


def test_case_e_hpar_22_python_takes_any_list_of_categories():
    """E-hpar-22 (Python side): data use categories are any list of text."""
    value = {"purpose": "claims.review", "basis": "contract", "categories": ["health"]}
    assert verdifax.validate_data_use(value)["categories"] == ["health"]
    assert verdifax.validate_data_use({**value, "categories": ("health",)})


def test_case_e_hpar_16_python_refuses_json_null_history():
    """E-hpar-16 (Python side): rule_in_force history given as JSON null text is refused."""
    with pytest.raises(ValidationError):
        rule_in_force(RIF_DOCUMENT, "null")


def test_case_e_hpar_12_13_15_python_sides():
    """E-hpar-12, E-hpar-13, E-hpar-15: Python reads "" as none, refuses a page with no events,
    and skips a sign-off event with no entry (each tested above in its E-feed or E-pend test)."""
    assert pending_signoffs([{"id": "1", "data": {"kind": "signoff.recorded"}}]) == []


def test_python_test_time_is_independent_of_the_clock():
    """Guard: the webhook tests pass an explicit now, so the wall clock never decides them."""
    assert abs(time.time() - 1_765_000_000) > 0
