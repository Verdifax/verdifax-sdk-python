"""SDK 1.17: data use, the declared client, the account stop, tool allowlists
and the round 64 feed kinds.

Every answer below is fixed by the shared vectors ``sdk-data-use-vector.json``
and ``sdk-account-stop-vector.json``, which the four SDKs read and which were
checked against the server's own code. Requests go to ``httpx.MockTransport``,
so nothing reaches the network. The fake server below builds each sealed
record from the request it was sent, the way the server does, so a test can
also hand back a record that differs from what was sent.
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any, Callable, Optional

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

import verdifax
from tests.test_jobs import SEED, async_client, sync_client
from verdifax import (
    SIGNAL_KINDS,
    APIError,
    SignOffRefusedError,
    ValidationError,
    VerdifaxError,
    account_stop_subject,
    hmac_sha256_reference,
    owner_change_preimage,
    pending_signoffs,
    validate_data_use,
)
from verdifax._requests import ACCOUNT_SETTING_CHANGES, policy_context_block, with_attested_flag
from verdifax._round64 import AGENT_TOOLS, NEVER_GRANTED, STOP_PERMISSION
from verdifax._signals import signal_page, webhook_body
from verdifax._signing import load_signing_key, owner_change_signature

HERE = Path(__file__).parent
DATA_USE = json.loads((HERE / "sdk-data-use-vector.json").read_text(encoding="utf-8"))
STOP = json.loads((HERE / "sdk-account-stop-vector.json").read_text(encoding="utf-8"))
OWNER_KEY_ID = 12
PUBLIC_KEY = STOP["signatures"]["public_key"]


# ── data use (sdk-data-use-vector.json) ───────────────────────────────────────


@pytest.mark.parametrize("code", DATA_USE["code"]["accept"])
def test_a_code_the_server_accepts_is_accepted(code):
    validate_data_use({"purpose": code, "basis": code, "categories": [code]})


@pytest.mark.parametrize("code", DATA_USE["code"]["refuse"])
def test_a_code_the_server_refuses_is_refused_in_every_place(code):
    for declaration in (
        {"purpose": code, "basis": "b"},
        {"purpose": "p", "basis": code},
        {"purpose": "p", "basis": "b", "categories": [code]},
    ):
        with pytest.raises(ValidationError, match="data_use"):
            validate_data_use(declaration)


@pytest.mark.parametrize("reference", DATA_USE["reference"]["accept"])
def test_a_reference_the_server_accepts_is_accepted(reference):
    assert validate_data_use({"purpose": "p", "basis": "b", "reference": reference})[
        "reference"
    ] == (reference)


@pytest.mark.parametrize("reference", DATA_USE["reference"]["refuse"])
def test_a_plain_or_malformed_reference_is_refused(reference):
    with pytest.raises(ValidationError, match="reference"):
        validate_data_use({"purpose": "p", "basis": "b", "reference": reference})


@pytest.mark.parametrize(
    "case", DATA_USE["declarations"]["accept"], ids=lambda c: c["name"]  # type: ignore[no-any-return]
)
def test_the_declarations_the_server_accepts_are_sent_as_given(case):
    assert validate_data_use(case["data_use"]) == case["data_use"]
    block = policy_context_block({"data_use": case["data_use"]})
    assert block == {"data_use": case["data_use"]}


@pytest.mark.parametrize(
    "case", DATA_USE["declarations"]["refuse"], ids=lambda c: c["name"]  # type: ignore[no-any-return]
)
def test_the_declarations_the_server_refuses_are_refused_before_sending(case):
    with pytest.raises(ValidationError):
        validate_data_use(case["data_use"])
    with pytest.raises(ValidationError):
        policy_context_block({"data_use": case["data_use"]})


@pytest.mark.parametrize("case", DATA_USE["hmac_reference"]["accept"], ids=lambda c: c["id"])
def test_the_keyed_reference_is_the_vectors(case):
    reference = hmac_sha256_reference(bytes.fromhex(case["key_hex"]), case["id"])
    assert reference == case["reference"]
    validate_data_use({"purpose": "p", "basis": "b", "reference": reference})


@pytest.mark.parametrize(
    "case", DATA_USE["hmac_reference"]["refuse"], ids=lambda c: c["name"]  # type: ignore[no-any-return]
)
def test_the_keyed_reference_refuses_a_short_key_or_an_empty_identifier(case):
    with pytest.raises(ValidationError):
        hmac_sha256_reference(bytes.fromhex(case["key_hex"]), case["id"])


def test_the_keyed_reference_takes_only_bytes_as_its_key():
    with pytest.raises(ValidationError, match="bytes"):
        hmac_sha256_reference("k" * 64, "CN-48213")  # type: ignore[arg-type]


@pytest.mark.parametrize("value", DATA_USE["client_field"]["accept"])
def test_a_declared_client_the_server_accepts_is_accepted(value):
    for name in ("client_name", "client_version"):
        assert with_attested_flag({name: value})[name] == value
        verdifax.AttestedContext(**{name: value})


@pytest.mark.parametrize("value", DATA_USE["client_field"]["refuse"])
def test_a_declared_client_the_server_refuses_is_refused(value):
    for name in ("client_name", "client_version"):
        with pytest.raises(ValidationError, match=name):
            with_attested_flag({name: value})


def test_a_run_sends_the_data_use_and_the_declared_client():
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(422, json={"ok": False, "error": "stopped here"})

    declaration = DATA_USE["declarations"]["accept"][1]["data_use"]
    client = sync_client(handler, signing_key=None)
    with pytest.raises(APIError):
        client.attest(
            payload="hello",
            program_id="a" * 64,
            route_id="r",
            registry_record_hash="b" * 64,
            attested_context=verdifax.AttestedContext(
                client_name="Claude Code", client_version="2.9.0"
            ),
            policy_context={"data_use": declaration},
        )
    body = json.loads(seen[0].content)
    assert body["policy_context"]["data_use"] == declaration
    assert body["attested_context"]["client_name"] == "Claude Code"
    assert body["attested_context"]["client_version"] == "2.9.0"


def test_a_run_with_a_bad_declaration_sends_nothing():
    seen: list[httpx.Request] = []
    client = sync_client(lambda r: seen.append(r) or httpx.Response(200), signing_key=None)
    with pytest.raises(ValidationError):
        client.attest(
            payload="hello",
            program_id="a" * 64,
            route_id="r",
            registry_record_hash="b" * 64,
            policy_context={"data_use": {"purpose": "p", "basis": "b", "reference": "CN-48213"}},
        )
    with pytest.raises(ValidationError, match="client_name"):
        verdifax.AttestedContext(client_name=" Claude")
    late = verdifax.AttestedContext(client_name="Claude")
    late.client_name = "Claude\n"
    with pytest.raises(ValidationError, match="client_name"):
        client.attest(
            payload="hello",
            program_id="a" * 64,
            route_id="r",
            registry_record_hash="b" * 64,
            attested_context=late,
        )
    assert seen == []


# ── the stop subject and its signature (sdk-account-stop-vector.json) ─────────


def subject_args(case: dict[str, Any]) -> dict[str, Any]:
    return {
        "signoffs": case["signoffs"],
        "webhooks": case["webhooks"],
        "lifts_sequence": case["lifts_sequence"],
        "reason": case["reason"],
    }


@pytest.mark.parametrize("case", STOP["subjects"], ids=lambda c: c["name"])
def test_the_stop_subject_is_the_vectors(case):
    assert account_stop_subject(case["action"], case["key_id"], **subject_args(case)) == (
        case["subject"]
    )


@pytest.mark.parametrize("case", STOP["subject_refuse"], ids=lambda c: c["name"])
def test_the_stop_subject_refuses_what_the_server_refuses(case):
    with pytest.raises(ValidationError):
        account_stop_subject(case["action"], case["key_id"], **subject_args(case))


@pytest.mark.parametrize("case", STOP["signatures"]["cases"], ids=lambda c: c["name"])
def test_the_owner_signs_the_vectors_bytes(case):
    key = load_signing_key(bytes.fromhex(STOP["signatures"]["seed_hex"]))
    assert base64.b64encode(key.public_key().public_bytes_raw()).decode() == PUBLIC_KEY
    preimage = owner_change_preimage(
        case["account"], case["change"], case["subject"], case["signed_at"], case["nonce"]
    )
    assert preimage.hex() == case["preimage_hex"]
    signature = owner_change_signature(
        key, case["account"], case["change"], case["subject"], case["signed_at"], case["nonce"]
    )
    assert signature["signature"] == case["signature"]


def test_the_stop_changes_and_the_setting_are_the_vectors():
    assert STOP["changes"] == {"stop": "account.stopped", "resume": "account.resumed"}
    assert ACCOUNT_SETTING_CHANGES[STOP["setting"]["route"]] == STOP["setting"]["change"]


def test_the_seed_is_the_one_the_clients_sign_with():
    assert SEED == bytes.fromhex(STOP["signatures"]["seed_hex"])


# ── a fake server that seals what it was sent ─────────────────────────────────


def verify_owner(body: dict[str, Any], change: str, subject: str) -> None:
    sig = body["owner_signature"]
    preimage = owner_change_preimage("account-7", change, subject, sig["signed_at"], sig["nonce"])
    Ed25519PublicKey.from_public_bytes(base64.b64decode(PUBLIC_KEY)).verify(
        base64.b64decode(sig["signature"]), preimage
    )


def reason_hash(body: dict[str, Any]) -> str:
    text = body.get("reason", "")
    return hashlib.sha256(text.encode()).hexdigest() if text else ""


class FakeServer:
    """Answers the account routes, sealing each stop and resume from its request."""

    def __init__(
        self,
        keys: Optional[list[dict[str, Any]]] = None,
        holds: Optional[list[dict[str, Any]]] = None,
        tamper: Optional[Callable[[dict[str, Any]], None]] = None,
        status: int = 200,
        error: Optional[dict[str, Any]] = None,
    ) -> None:
        self.seen: list[httpx.Request] = []
        self.keys = (
            keys
            if keys is not None
            else [
                {"id": 3, "owner": True, "revoked": True},
                {"id": OWNER_KEY_ID, "owner": True, "revoked": False},
                {"id": 40, "owner": False, "revoked": False},
            ]
        )
        self.holds = (
            holds
            if holds is not None
            else [
                {"holder": "verdifax", "stop_sequence": 5, "scope": {}},
                {"holder": "owner", "stop_sequence": 41, "scope": {}},
            ]
        )
        self.tamper = tamper
        self.status = status
        self.error = error

    def record(self, request: httpx.Request, body: dict[str, Any]) -> dict[str, Any]:
        path = request.url.path
        admin = path.startswith("/admin/")
        action = "resume" if path.endswith("/resume") else "stop"
        rec: dict[str, Any] = {
            "format": "verdifax.account-stop.v1",
            "action": action,
            "decided_by": "verdifax_admin" if admin else "owner",
            "runs_in_progress": 0,
            "changed_at": "2026-11-18T12:00:01Z",
            "signal": {"signal_account": "account-7", "signal_sequence": 50},
            "account_stop_hash": "f" * 64,
        }
        if not admin:
            rec["key_id"] = OWNER_KEY_ID
        if action == "stop":
            rec["scope"] = {"signoffs": body["signoffs"], "webhooks": body["webhooks"]}
        else:
            rec["lifts_sequence"] = body.get("lifts_sequence", 5)
        if reason_hash(body):
            rec["reason_sha256"] = reason_hash(body)
        if "owner_signature" in body:
            rec["owner_signature"] = {**body["owner_signature"], "public_key": PUBLIC_KEY}
        elif not admin and action == "stop":
            rec["unsigned"] = "unsigned: the server's word"
        if self.tamper is not None:
            self.tamper(rec)
        return rec

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.seen.append(request)
        route = (request.method, request.url.path)
        if self.error is not None and request.method == "POST":
            return httpx.Response(self.status, json=self.error)
        if route == ("GET", "/account"):
            return httpx.Response(200, json={"ok": True, "account_id": "account-7"})
        if route == ("GET", "/account/keys"):
            return httpx.Response(200, json={"ok": True, "keys": self.keys})
        if route == ("GET", "/account/stop"):
            return httpx.Response(
                200, json={"ok": True, "stopped": bool(self.holds), "holds": self.holds}
            )
        body = json.loads(request.content) if request.content else {}
        return httpx.Response(200, json={"ok": True, "account_stop": self.record(request, body)})

    def body(self, index: int = -1) -> dict[str, Any]:
        result: dict[str, Any] = json.loads(self.seen[index].content)
        return result

    def routes(self) -> list[str]:
        return [f"{r.method} {r.url.path}" for r in self.seen]


# ── stop_account and resume_account ───────────────────────────────────────────


def test_a_signed_stop_reads_the_account_and_owner_key_then_signs_the_vectors_subject():
    server = FakeServer()
    answer = sync_client(server).stop_account("refuse", "pause", "incident 42")
    assert server.routes() == ["GET /account", "GET /account/keys", "POST /account/stop"]
    body = server.body()
    assert set(body) == {"signoffs", "webhooks", "reason", "owner_signature"}
    assert (body["signoffs"], body["webhooks"], body["reason"]) == (
        "refuse",
        "pause",
        "incident 42",
    )
    verify_owner(body, "account.stopped", STOP["subjects"][1]["subject"])
    assert answer["account_stop"]["key_id"] == OWNER_KEY_ID


def test_a_stop_with_key_id_and_account_id_reads_nothing_first():
    server = FakeServer()
    sync_client(server).stop_account(key_id=OWNER_KEY_ID, account_id="account-7")
    assert server.routes() == ["POST /account/stop"]
    verify_owner(server.body(), "account.stopped", STOP["subjects"][0]["subject"])
    assert "reason" not in server.body()


def test_an_unsigned_stop_carries_no_signature_and_needs_no_signing_key():
    server = FakeServer()
    answer = sync_client(server, signing_key=None).stop_account(unsigned=True)
    assert server.routes() == ["POST /account/stop"]
    assert server.body() == {"signoffs": "accept", "webhooks": "continue"}
    assert answer["account_stop"]["unsigned"]


def test_a_signed_stop_without_a_signing_key_sends_nothing():
    server = FakeServer()
    with pytest.raises(ValidationError, match="unsigned=True"):
        sync_client(server, signing_key=None).stop_account()
    assert server.seen == []


@pytest.mark.parametrize(
    "keys",
    [
        [{"id": 3, "owner": True, "revoked": True}],
        [{"id": 3, "owner": True, "revoked": False}, {"id": 4, "owner": True, "revoked": False}],
    ],
    ids=["no active owner key", "two active owner keys"],
)
def test_a_stop_asks_for_key_id_unless_one_owner_key_is_active(keys):
    server = FakeServer(keys=keys)
    with pytest.raises(VerdifaxError, match="key_id"):
        sync_client(server).stop_account()
    assert "POST /account/stop" not in server.routes()


@pytest.mark.parametrize(
    "args",
    [
        {"signoffs": "deny"},
        {"webhooks": "stop"},
        {"reason": "é" * 501},
        {"key_id": 0},
        {"account_id": "7"},
        {"unsigned": 1},
    ],
)
def test_a_bad_stop_sends_nothing(args):
    server = FakeServer()
    with pytest.raises(ValidationError):
        sync_client(server).stop_account(**args)
    assert server.seen == []


def tamperings() -> list[tuple[str, Callable[[dict[str, Any]], None]]]:
    def set_(name: str, value: Any) -> Callable[[dict[str, Any]], None]:
        return lambda rec: rec.__setitem__(name, value)

    def sig(name: str, value: Any) -> Callable[[dict[str, Any]], None]:
        return lambda rec: rec["owner_signature"].__setitem__(name, value)

    return [
        ("format", set_("format", "verdifax.account-stop.v2")),
        ("action", set_("action", "resume")),
        ("decided_by", set_("decided_by", "verdifax_admin")),
        ("key_id", set_("key_id", 99)),
        ("scope", set_("scope", {"signoffs": "accept", "webhooks": "pause"})),
        ("reason_sha256", set_("reason_sha256", "0" * 64)),
        ("signature", sig("signature", "AAAA")),
        ("nonce", sig("nonce", "1" * 32)),
        ("signed_at", sig("signed_at", "2026-01-01T00:00:00Z")),
        ("public_key", sig("public_key", "B" * 43 + "=")),
        ("no signature", lambda rec: rec.pop("owner_signature")),
    ]


@pytest.mark.parametrize("name, tamper", tamperings(), ids=[t[0] for t in tamperings()])
def test_a_sealed_stop_that_differs_from_what_was_sent_raises(name, tamper):
    with pytest.raises(VerdifaxError, match="account stop record"):
        sync_client(FakeServer(tamper=tamper)).stop_account("refuse", "pause", "incident 42")


@pytest.mark.parametrize(
    "tamper",
    [
        lambda rec: rec.pop("unsigned"),
        lambda rec: rec.__setitem__("owner_signature", {"signature": "x"}),
    ],
    ids=["no unsigned statement", "a signature none was sent"],
)
def test_an_unsigned_stop_must_be_sealed_as_the_servers_word(tamper):
    with pytest.raises(VerdifaxError):
        sync_client(FakeServer(tamper=tamper), signing_key=None).stop_account(unsigned=True)


def test_a_resume_reads_the_owners_stop_and_signs_the_place_it_lifts():
    server = FakeServer()
    answer = sync_client(server).resume_account()
    assert server.routes() == [
        "GET /account",
        "GET /account/keys",
        "GET /account/stop",
        "POST /account/resume",
    ]
    body = server.body()
    assert body["lifts_sequence"] == 41
    verify_owner(body, "account.resumed", "resume key=12 lifts=41 reason_sha256=")
    assert answer["account_stop"]["lifts_sequence"] == 41


def test_a_resume_with_its_place_signs_the_vectors_subject():
    server = FakeServer()
    sync_client(server).resume_account(7, key_id=OWNER_KEY_ID, account_id="account-7")
    assert server.routes() == ["POST /account/resume"]
    verify_owner(server.body(), "account.resumed", STOP["subjects"][3]["subject"])


def test_a_resume_with_no_owner_stop_standing_sends_nothing():
    server = FakeServer(holds=[{"holder": "verdifax", "stop_sequence": 5}])
    with pytest.raises(VerdifaxError, match="no owner stop"):
        sync_client(server).resume_account()
    assert "POST /account/resume" not in server.routes()


def test_a_resume_is_always_signed():
    server = FakeServer()
    with pytest.raises(ValidationError, match="signing_key"):
        sync_client(server, signing_key=None).resume_account(7)
    assert server.seen == []


@pytest.mark.parametrize(
    "tamper",
    [
        lambda rec: rec.__setitem__("lifts_sequence", 40),
        lambda rec: rec.__setitem__("decided_by", "verdifax_admin"),
        lambda rec: rec["owner_signature"].__setitem__("nonce", "2" * 32),
    ],
    ids=["another place", "another holder", "another nonce"],
)
def test_a_sealed_resume_that_differs_raises(tamper):
    with pytest.raises(VerdifaxError, match="account stop record"):
        sync_client(FakeServer(tamper=tamper)).resume_account()


def test_get_account_stop_reads_the_route():
    server = FakeServer()
    assert sync_client(server).get_account_stop()["stopped"] is True
    assert server.routes() == ["GET /account/stop"]


def test_the_admin_stops_and_resumes_with_no_owner_signature():
    server = FakeServer()
    client = sync_client(server)
    client.admin_stop_account(7, "refuse", reason="fraud review")
    assert server.routes()[-1] == "POST /admin/accounts/7/stop"
    assert server.body() == {"signoffs": "refuse", "webhooks": "continue", "reason": "fraud review"}
    client.admin_resume_account(7)
    assert server.routes()[-1] == "POST /admin/accounts/7/resume"
    assert server.body() == {}
    client.admin_resume_account(7, 5)
    assert server.body() == {"lifts_sequence": 5}


@pytest.mark.parametrize(
    "call, tamper",
    [
        ("stop", lambda rec: rec.__setitem__("decided_by", "owner")),
        ("stop", lambda rec: rec.__setitem__("owner_signature", {"signature": "x"})),
        ("resume", lambda rec: rec.__setitem__("lifts_sequence", 6)),
    ],
    ids=["an owner's stop", "a signed stop", "another place"],
)
def test_a_sealed_admin_record_that_differs_raises(call, tamper):
    client = sync_client(FakeServer(tamper=tamper))
    with pytest.raises(VerdifaxError):
        if call == "stop":
            client.admin_stop_account(7)
        else:
            client.admin_resume_account(7, 5)


@pytest.mark.parametrize("account_id", [0, -1, True, "7"])
def test_a_bad_admin_account_sends_nothing(account_id):
    server = FakeServer()
    with pytest.raises(ValidationError):
        sync_client(server).admin_stop_account(account_id)
    assert server.seen == []


def test_set_account_setting_signs_verdifax_stop():
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        body = json.loads(request.content)
        change = {
            "action": "setting.verdifax_stop",
            "value": body["value"],
            "decided_by": "owner",
            "owner_signature": {**body["owner_signature"], "public_key": PUBLIC_KEY},
        }
        return httpx.Response(200, json={"ok": True, "account_change": change})

    sync_client(handler).set_account_setting("verdifax-stop", "blocked", account_id="account-7")
    assert seen[0].url.path == "/account/settings/verdifax-stop"
    verify_owner(json.loads(seen[0].content), "setting.verdifax_stop", "blocked")


async def test_the_async_client_stops_and_resumes_the_same_way():
    server = FakeServer()
    async with async_client(server) as client:
        await client.stop_account("refuse", "pause", "incident 42")
        verify_owner(server.body(), "account.stopped", STOP["subjects"][1]["subject"])
        await client.resume_account(7, key_id=OWNER_KEY_ID, account_id="account-7")
        verify_owner(server.body(), "account.resumed", STOP["subjects"][3]["subject"])
        await client.admin_stop_account(7)
        await client.admin_resume_account(7, 5)
        await client.get_account_stop()
    async with async_client(FakeServer(tamper=tamperings()[3][1])) as client:
        with pytest.raises(VerdifaxError, match="key_id"):
            await client.stop_account()


# ── a sign-off refused during a stop ──────────────────────────────────────────

APPROVER = bytes(range(64, 96))
TARGET = {"kind": "record", "run_id": 42, "digest": "a" * 64}


def signoff_handler(
    seen: list[httpx.Request], status: int, error: Callable[[dict[str, Any]], dict[str, Any]]
) -> Callable[[httpx.Request], httpx.Response]:
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.method == "GET":
            return httpx.Response(
                200, json={"ok": True, "chain_id": "account-7", "newest_signoff_hash": "0" * 64}
            )
        return httpx.Response(status, json=error(json.loads(request.content)))

    return handler


def refusal(body: dict[str, Any]) -> dict[str, Any]:
    record = {
        "format": "verdifax.signoff-refusal.v1",
        "chain_id": "account-7",
        "previous_signoff_hash": body["previous_signoff_hash"],
        "target": body["target"],
        "decision": body["decision"],
        "approver_key": body["approver_key"],
        "approver_id": 3,
        "signature": body["signature"],
        "signed_at": body["signed_at"],
        "nonce": body["nonce"],
        "stop_sequence": 41,
        "reason_code": "ACCOUNT_STOPPED",
        "refused_at": "2026-11-18T12:00:02Z",
        "signal": {},
        "signoff_refusal_hash": "e" * 64,
    }
    return {
        "ok": False,
        "error": "the account is stopped",
        "error_code": "ACCOUNT_STOPPED",
        "signoff_refusal": record,
        "record_hash": "e" * 64,
    }


def test_a_signoff_refused_during_a_stop_raises_the_sealed_refusal():
    seen: list[httpx.Request] = []
    client = sync_client(signoff_handler(seen, 409, refusal))
    with pytest.raises(SignOffRefusedError) as raised:
        client.sign_off(TARGET, "approve", APPROVER)
    sent = json.loads(seen[-1].content)
    error = raised.value
    assert isinstance(error, APIError) and error.status_code == 409
    assert error.signoff_refusal["signature"] == sent["signature"]
    assert error.signoff_refusal["format"] == "verdifax.signoff-refusal.v1"
    assert error.record_hash == "e" * 64


@pytest.mark.parametrize("name", ["signature", "nonce", "format"])
def test_a_refusal_naming_another_signoff_raises_a_plain_error(name):
    def other(body: dict[str, Any]) -> dict[str, Any]:
        answer = refusal(body)
        answer["signoff_refusal"][name] = "other"
        return answer

    with pytest.raises(VerdifaxError) as raised:
        sync_client(signoff_handler([], 409, other)).sign_off(TARGET, "approve", APPROVER)
    assert not isinstance(raised.value, APIError)


@pytest.mark.parametrize(
    "status, answer",
    [
        (409, lambda body: {"ok": False, "error": "the chain moved"}),
        (409, lambda body: {**refusal(body), "error_code": "CHAIN_MOVED"}),
        (422, lambda body: refusal(body)),
        (409, lambda body: {**refusal(body), "signoff_refusal": None}),
    ],
    ids=["another 409", "another code", "another status", "no record"],
)
def test_every_other_error_is_raised_as_before(status, answer):
    with pytest.raises(APIError) as raised:
        sync_client(signoff_handler([], status, answer)).sign_off(TARGET, "approve", APPROVER)
    assert not isinstance(raised.value, SignOffRefusedError)


async def test_the_async_signoff_raises_the_sealed_refusal():
    async with async_client(signoff_handler([], 409, refusal)) as client:
        with pytest.raises(SignOffRefusedError):
            await client.sign_off(TARGET, "approve", APPROVER, as_owner=True)


# ── tool allowlists ───────────────────────────────────────────────────────────


def test_the_tools_are_the_vectors():
    assert list(AGENT_TOOLS) == STOP["tools"]
    assert STOP_PERMISSION == STOP["stop_permission"]
    assert sorted(NEVER_GRANTED) == sorted(STOP["never_granted"])


def key_handler(seen: list[httpx.Request], echo: Optional[list[str]] = None) -> Any:
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        body = json.loads(request.content)
        answer: dict[str, Any] = {"ok": True, "id": 40, "secret": "s"}
        if "allowed_tools" in body:
            answer["allowed_tools"] = echo if echo is not None else sorted(body["allowed_tools"])
        return httpx.Response(200, json=answer)

    return handler


@pytest.mark.parametrize("case", STOP["allowlists"]["accept"], ids=lambda c: ",".join(c["sealed"]))
def test_an_allowlist_is_sent_as_given_and_read_back_sorted(case):
    seen: list[httpx.Request] = []
    answer = sync_client(key_handler(seen)).create_account_key(
        "agent", allowed_tools=case["allowed_tools"]
    )
    assert json.loads(seen[0].content)["allowed_tools"] == case["allowed_tools"]
    assert answer["allowed_tools"] == case["sealed"]


@pytest.mark.parametrize("case", STOP["allowlists"]["refuse"], ids=lambda c: c["name"])
def test_an_allowlist_the_server_refuses_sends_nothing(case):
    seen: list[httpx.Request] = []
    with pytest.raises(ValidationError):
        sync_client(key_handler(seen)).create_account_key(
            "agent", allowed_tools=case["allowed_tools"]
        )
    assert seen == []


@pytest.mark.parametrize("name", STOP["never_granted"])
def test_a_power_never_granted_says_so(name):
    with pytest.raises(ValidationError, match="can never be granted"):
        sync_client(key_handler([])).create_account_key("agent", allowed_tools=[name])


def test_a_key_without_an_allowlist_is_made_as_before():
    seen: list[httpx.Request] = []
    sync_client(key_handler(seen)).create_account_key("payments")
    assert json.loads(seen[0].content) == {"name": "payments"}


def test_a_sealed_allowlist_that_differs_raises():
    with pytest.raises(VerdifaxError, match="allowed_tools"):
        sync_client(key_handler([], echo=["get_record"])).create_account_key(
            "agent", allowed_tools=["seal_decision", "get_record"]
        )


@pytest.mark.parametrize("case", STOP["allowed_tools_header"], ids=lambda c: str(c["header"]))
def test_the_allowlist_is_read_from_the_stats_header(case):
    headers = {} if case["header"] is None else {"X-Verdifax-Allowed-Tools": case["header"]}

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/stats"
        return httpx.Response(200, json={"ok": True}, headers=headers)

    assert sync_client(handler).get_allowed_tools() == case["allowed_tools"]


async def test_the_async_client_reads_and_grants_allowlists():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/stats":
            return httpx.Response(200, json={}, headers={"X-Verdifax-Allowed-Tools": "read_feed"})
        return key_handler([])(request)

    async with async_client(handler) as client:
        assert await client.get_allowed_tools() == ["read_feed"]
        answer = await client.create_account_key("agent", allowed_tools=["account_stop"])
        assert answer["allowed_tools"] == ["account_stop"]


def test_a_refused_stats_read_raises():
    client = sync_client(lambda r: httpx.Response(401, json={"error": "no"}))
    with pytest.raises(APIError):
        client.get_allowed_tools()


# ── the round 64 feed kinds ───────────────────────────────────────────────────


def event(sequence: int, kind: str, entry: Any) -> dict[str, Any]:
    return {
        "id": f"account-7/{sequence}",
        "type": "com.verdifax." + kind,
        "data": {"kind": kind, "sequence": sequence, "entry": entry},
    }


def test_the_kind_list_ends_with_the_vectors_kinds_and_webhooks_may_name_them():
    assert SIGNAL_KINDS[-len(STOP["feed_kinds"]) :] == tuple(STOP["feed_kinds"])
    assert webhook_body("https://hooks.example.com/in", STOP["feed_kinds"])["types"] == (
        STOP["feed_kinds"]
    )


def test_a_page_with_new_and_unknown_kinds_is_read_as_sent():
    events = [event(i + 1, kind, {"format": "x"}) for i, kind in enumerate(STOP["feed_kinds"])]
    events.append(event(99, "future.kind", {"anything": True}))
    page = {"events": events, "next_after": 99, "newest": 99}
    assert signal_page(json.loads(json.dumps(page)), "GET /signals") == page


def test_a_refused_signoff_never_counts_as_an_approval():
    sealed = {"run_id": 10, "signoff_required": True, "setup_hash": "a" * 64}
    refused = {"target": {"kind": "record", "run_id": 10}, "decision": "approve"}
    events = [event(1, "run.sealed", sealed), event(2, "signoff.refused", refused)]
    events += [event(3 + i, kind, {}) for i, kind in enumerate(STOP["feed_kinds"])]
    assert pending_signoffs(events) == [10]
    events.append(event(20, "signoff.recorded", refused))
    assert pending_signoffs(events) == []


def test_the_record_types_are_exported():
    for name in (
        "SetupChangeRecord",
        "PolicyReviewDueRecord",
        "AccountStopRecord",
        "SignOffRefusalRecord",
        "SignOffRefusedError",
        "hmac_sha256_reference",
        "validate_data_use",
        "account_stop_subject",
    ):
        assert name in verdifax.__all__ and hasattr(verdifax, name), name
