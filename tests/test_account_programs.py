"""The account's own program list (December 20, 2026): register, revoke, list."""

from __future__ import annotations

import hashlib
from typing import Any

import httpx
import pytest

from tests.test_account_changes import ACCOUNT, OWNER_PUBLIC_KEY, assert_owner_signature
from tests.test_jobs import async_client, sent_body, sync_client
from verdifax import APIError, ValidationError, VerdifaxClient, VerdifaxError, program_record_hash

PROGRAM_ID = "a" * 64
PROGRAM_HASH = "c" * 64
# Computed with the orchestrator's registry.RecordHash (Go).
VECTORS = [
    (
        (PROGRAM_ID, "1.0.0", PROGRAM_HASH, "NONE_DEVELOPMENT", ["route-signed"]),
        "3593636109f897d53d9b51174a4650731ba8014bb9f68151c728359edd0c463e",
    ),
    (
        (PROGRAM_ID, "2.0.0-\u00e9", PROGRAM_HASH, "SEV_SNP_VM", ["route-z", "route-a"]),
        "46c3d950d6e644a537ea8c07f3e4eb88bb21c97333e532650bd668048aa225e3",
    ),
]


def written_out(
    program_id: str, version: str, program_hash: str, hardware: str, routes: list[str]
) -> str:
    """The server's record hash, written out independently of the SDK."""
    text = b"program.registry.v1."
    for field in [program_id, version, program_hash, hardware, *sorted(routes)]:
        raw = field.encode("utf-8")
        text += str(len(raw)).encode() + b":" + raw
    return hashlib.sha256(text).hexdigest()


@pytest.mark.parametrize("fields, expected", VECTORS)
def test_the_record_hash_is_the_servers(fields, expected):
    assert program_record_hash(*fields) == expected
    assert written_out(*fields) == expected


def test_route_order_does_not_change_the_hash():
    one = program_record_hash(PROGRAM_ID, "1", PROGRAM_HASH, "SEV_SNP_VM", ["b", "a"])
    assert one == program_record_hash(PROGRAM_ID, "1", PROGRAM_HASH, "SEV_SNP_VM", ["a", "b"])


def sealed(body: dict, action: str, value: str) -> dict[str, Any]:
    return {
        "format": "verdifax.account-change.v1",
        "action": action,
        "decided_by": "owner",
        "key_id": 0,
        "value": value,
        "changed_at": "2026-12-20T18:00:01.5Z",
        "owner_signature": {"public_key": OWNER_PUBLIC_KEY, **body["owner_signature"]},
        "signal": {"account": "account-7", "sequence": 11},
        "account_change_hash": "a" * 64,
    }


def program_server(seen: list[httpx.Request], already: bool = False, tamper: str = ""):
    """A server that seals what it is sent, or answers with a change it altered."""

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        path = request.url.path
        if (request.method, path) == ("GET", "/account"):
            return httpx.Response(200, json=ACCOUNT)
        if (request.method, path) == ("GET", "/account/programs"):
            return httpx.Response(
                200,
                json={
                    "ok": True,
                    "count": 0,
                    "records": [],
                    "program_check": {"value": "required", "source": "default"},
                },
            )
        body = sent_body(request)
        if path == "/account/programs":
            record_hash = written_out(
                body["program_id"],
                body["program_version"],
                body["program_hash"],
                body["hardware_class"],
                body["routes"],
            )
            record = {
                k: body[k]
                for k in ("program_id", "program_version", "program_hash", "hardware_class")
            }
            record.update(
                routes=sorted(body["routes"]),
                record_hash="f" * 64 if tamper == "hash" else record_hash,
                status="active",
                created_at="2026-12-20T18:00:01Z",
            )
            change = None if already else sealed(body, "program.registered", record_hash)
            if tamper == "value" and change:
                change["value"] = "e" * 64
            return httpx.Response(
                200, json={"ok": True, "record": record, "account_change": change}
            )
        if path == "/account/programs/revoke":
            change = sealed(body, "program.revoked", body["record_hash"])
            if tamper == "action":
                change["action"] = "program.registered"
            return httpx.Response(
                200,
                json={
                    "ok": True,
                    "record_hash": body["record_hash"],
                    "revoked": True,
                    "account_change": change,
                },
            )
        return httpx.Response(404, json={"error": "not found"})

    return handler


def register(client: VerdifaxClient, **over: Any) -> dict[str, Any]:
    args: dict[str, Any] = dict(
        program_id=PROGRAM_ID,
        program_version="1.0.0",
        program_hash=PROGRAM_HASH,
        hardware_class="SEV_SNP_VM",
        routes=["route-b", "route-a"],
    )
    args.update(over)
    return client.register_account_program(**args)


def test_register_signs_the_record_hash_and_checks_the_seal():
    seen: list[httpx.Request] = []
    answer = register(sync_client(program_server(seen)))
    expected = written_out(PROGRAM_ID, "1.0.0", PROGRAM_HASH, "SEV_SNP_VM", ["route-a", "route-b"])
    assert answer["record"]["record_hash"] == expected
    assert [(r.method, r.url.path) for r in seen] == [
        ("GET", "/account"),
        ("POST", "/account/programs"),
    ]
    body = sent_body(seen[1])
    assert list(body) == [
        "program_id",
        "program_version",
        "program_hash",
        "hardware_class",
        "routes",
        "owner_signature",
    ]
    assert_owner_signature(body["owner_signature"], "account-7", "program.registered", expected)


def test_register_again_returns_the_unchanged_answer():
    answer = register(sync_client(program_server([], already=True)))
    assert answer["account_change"] is None


@pytest.mark.parametrize(
    "tamper, message", [("hash", "another record_hash"), ("value", "another value")]
)
def test_register_refuses_an_answer_that_differs(tamper, message):
    with pytest.raises(VerdifaxError, match=message):
        register(sync_client(program_server([], tamper=tamper)))


@pytest.mark.parametrize(
    "over, message",
    [
        ({"program_id": "A" * 64}, "program_id"),
        ({"program_hash": "c" * 63}, "program_hash"),
        ({"program_version": ""}, "program_version"),
        ({"program_version": "v" * 65}, "program_version"),
        ({"hardware_class": "SGX"}, "hardware_class"),
        ({"routes": []}, "routes must hold"),
        ({"routes": "route-a"}, "routes must be a list"),
        ({"routes": ["r"] * 2}, "each route once"),
        ({"routes": ["r" * 201]}, "each route must be"),
        ({"routes": [f"r{i}" for i in range(257)]}, "routes must hold"),
    ],
)
def test_register_refuses_a_bad_record_before_sending(over, message):
    seen: list[httpx.Request] = []
    with pytest.raises(ValidationError, match=message):
        register(sync_client(program_server(seen)), **over)
    assert seen == []


def test_register_needs_a_signing_key():
    seen: list[httpx.Request] = []
    client = sync_client(program_server(seen), signing_key=None)
    with pytest.raises(ValidationError, match="signing_key"):
        register(client)
    assert seen == []


def test_revoke_signs_the_record_hash_and_checks_the_seal():
    seen: list[httpx.Request] = []
    answer = sync_client(program_server(seen)).revoke_account_program("d" * 64)
    assert answer["revoked"] is True
    body = sent_body(seen[1])
    assert list(body) == ["record_hash", "owner_signature"]
    assert_owner_signature(body["owner_signature"], "account-7", "program.revoked", "d" * 64)
    with pytest.raises(VerdifaxError, match="another action"):
        sync_client(program_server([], tamper="action")).revoke_account_program("d" * 64)
    with pytest.raises(ValidationError, match="record_hash"):
        sync_client(program_server([])).revoke_account_program("nothex")


def test_list_reads_the_records_and_the_check():
    answer = sync_client(program_server([])).list_account_programs()
    assert answer["program_check"] == {"value": "required", "source": "default"}


def test_a_server_refusal_is_an_api_error():
    def refuse(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/account":
            return httpx.Response(200, json=ACCOUNT)
        return httpx.Response(409, json={"error": "registered with a different record"})

    with pytest.raises(APIError):
        register(sync_client(refuse))


async def test_the_async_client_does_the_same():
    seen: list[httpx.Request] = []
    client = async_client(program_server(seen))
    answer = await client.register_account_program(
        PROGRAM_ID, "1.0.0", PROGRAM_HASH, "NONE_DEVELOPMENT", ["route-signed"]
    )
    assert answer["record"]["record_hash"] == VECTORS[0][1]
    assert (await client.revoke_account_program("d" * 64))["revoked"] is True
    assert (await client.list_account_programs())["ok"] is True
