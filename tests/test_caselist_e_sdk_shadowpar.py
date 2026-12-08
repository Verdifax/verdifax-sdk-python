"""Case list group e_sdk, part shadowpar: the `verdifax shadow` command and
the SDK transport parity rows, Python side.

Each test is named after its case ID. The shadow command is run end to end
against a real HTTP server on 127.0.0.1, so each row goes through the real
client and transport; nothing leaves this machine. The production default is
checked by recording the client's settings, never by calling it.
"""

from __future__ import annotations

import base64
import csv
import datetime as _dt
import hashlib
import http.server
import json
import threading
from pathlib import Path
from typing import Any, Callable, Optional
from unittest import mock

import httpx
import pytest

import verdifax
from tests.conftest import make_execute_response
from verdifax import (
    APIError,
    AsyncVerdifaxClient,
    StageError,
    ValidationError,
    VerdifaxClient,
    VerdifaxError,
    cli,
)

PROGRAM_ID = "a" * 64
REGISTRY = "b" * 64


# ── a real HTTP server on 127.0.0.1 ─────────────────────────────────────────


class _Server:
    def __init__(self, answer: Callable[[int, dict[str, Any]], tuple[int, dict[str, Any]]]):
        self.answer = answer
        self.requests: list[dict[str, Any]] = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a: Any) -> None:  # quiet
                pass

            def _serve(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                try:
                    body = json.loads(raw) if raw else {}
                except ValueError:
                    body = {}
                info = {
                    "method": self.command,
                    "path": self.path,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "body": body,
                }
                outer.requests.append(info)
                status, reply = outer.answer(len(outer.requests) - 1, info)
                if isinstance(reply, bytes):
                    data, ctype = reply, "application/pdf"
                else:
                    data, ctype = json.dumps(reply).encode(), "application/json"
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = _serve
            do_POST = _serve

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self) -> "_Server":
        self.thread.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join()


def _ok(index: int, info: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    body = make_execute_response()
    body["run_id"] = 100 + index
    return 200, body


def _inner(body: dict[str, Any]) -> dict[str, Any]:
    """The /execute body as the server reads it, signed or not."""
    if "signed_request" in body:
        return json.loads(body["signed_request"])
    return body


def _payload(info: dict[str, Any]) -> dict[str, Any]:
    inner = _inner(info["body"])
    return json.loads(inner.get("payload_text") or inner["payload"])


def _write_csv(
    tmp_path: Path, header: list[str], rows: list[list[str]], name: str = "d.csv"
) -> Path:
    p = tmp_path / name
    with p.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(header)
        for r in rows:
            w.writerow(r)
    return p


def _results(src: Path) -> list[list[str]]:
    out = src.with_suffix(src.suffix + ".verdifax-results.csv")
    with out.open(newline="", encoding="utf-8") as f:
        return list(csv.reader(f))


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "VERDIFAX_BASE_URL",
        "VERDIFAX_API_URL",
        "VERDIFAX_API_KEY",
        "VERDIFAX_TIMEOUT_MS",
        "VERDIFAX_MAX_RETRIES",
    ):
        monkeypatch.delenv(name, raising=False)


def _shadow(server: _Server, src: Path, *extra: str) -> int:
    return cli.main(["shadow", str(src), "--base-url", server.url, "--key", "vfx_test", *extra])


HEADER = ["applicant_id", "income", "decision"]
ROWS = [["A-1", "41000", "deny"], ["A-2", "88000", "approve"], ["A-3", "52000", "deny"]]


# ── verdifax shadow ─────────────────────────────────────────────────────────


def test_case_e_shadow01_no_subcommand_prints_help_exit_2(
    capsys: pytest.CaptureFixture[str],
) -> None:
    # E-shadow-01
    rc = cli.main([])
    out = capsys.readouterr().out
    assert rc == 2
    assert "usage: verdifax" in out
    assert "shadow" in out


def test_case_e_shadow02_missing_csv_is_an_error_and_nothing_sent(tmp_path: Path, capsys) -> None:
    # E-shadow-02
    missing = tmp_path / "nope.csv"
    with _Server(_ok) as server:
        rc = _shadow(server, missing)
    err = capsys.readouterr().err
    assert rc == 2
    assert f"error: {missing} not found" in err
    assert server.requests == []


def test_case_e_shadow03_empty_file_has_no_header_row(tmp_path: Path, capsys) -> None:
    # E-shadow-03
    src = tmp_path / "empty.csv"
    src.write_bytes(b"")
    with _Server(_ok) as server:
        rc = _shadow(server, src)
    assert rc == 2
    assert "error: CSV has no header row" in capsys.readouterr().err
    assert server.requests == []


def test_case_e_shadow04_byte_order_mark_removed(tmp_path: Path) -> None:
    # E-shadow-04
    src = tmp_path / "bom.csv"
    src.write_bytes("﻿applicant_id,income\nA-1,41000\n".encode("utf-8"))
    with _Server(_ok) as server:
        rc = _shadow(server, src, "--hash", "applicant_id")
    assert rc == 0
    sent = _payload(server.requests[0])
    assert set(sent) == {"applicant_id", "income"}
    assert sent["applicant_id"] == hashlib.sha256(b"A-1").hexdigest()


def test_case_e_shadow05_latin1_csv_is_an_error_line(tmp_path: Path, capsys) -> None:
    # E-shadow-05 (SUSPECT; regression test in tests/test_case_list_k.py:
    # test_case_e_shadow05_csv_not_utf8_is_an_error_line)
    src = tmp_path / "latin1.csv"
    src.write_bytes("name,decision\nJosé,deny\n".encode("latin-1"))
    with _Server(_ok) as server:
        rc = _shadow(server, src)
    err = capsys.readouterr().err
    assert rc == 2
    assert err.startswith("error: ")
    assert "not UTF-8" in err
    assert "Traceback" not in err
    assert server.requests == []


def test_case_e_shadow06_header_only_writes_header_and_sends_nothing(
    tmp_path: Path, capsys
) -> None:
    # E-shadow-06
    src = _write_csv(tmp_path, HEADER, [])
    with _Server(_ok) as server:
        rc = _shadow(server, src)
    out = capsys.readouterr().out
    assert rc == 0
    assert "done: 0 sealed, 0 failed" in out
    assert _results(src) == [["row_index", "status", "run_id", "manifest_hash", "error"]]
    assert server.requests == []


def test_case_e_shadow08_hash_list_trimmed_and_empty_items_dropped(tmp_path: Path) -> None:
    # E-shadow-08
    src = _write_csv(tmp_path, ["a", "b", "c"], [["1", "2", "3"]])
    with _Server(_ok) as server:
        rc = _shadow(server, src, "--hash", "a, ,b,")
    assert rc == 0
    sent = _payload(server.requests[0])
    assert sent["a"] == hashlib.sha256(b"1").hexdigest()
    assert sent["b"] == hashlib.sha256(b"2").hexdigest()
    assert sent["c"] == "3"


def test_case_e_shadow10_hash_without_salt_is_plain_sha256_with_a_note(
    tmp_path: Path, capsys
) -> None:
    # E-shadow-10
    src = _write_csv(tmp_path, HEADER, ROWS[:1])
    with _Server(_ok) as server:
        rc = _shadow(server, src, "--hash", "income")
    out = capsys.readouterr().out
    assert rc == 0
    assert _payload(server.requests[0])["income"] == hashlib.sha256(b"41000").hexdigest()
    assert "hashing without --salt" in out
    assert "--salt is recommended" in out


def test_case_e_shadow10_salt_changes_the_hash(tmp_path: Path, capsys) -> None:
    # E-shadow-10 (the salted contrast: no note, keyed hash)
    src = _write_csv(tmp_path, HEADER, ROWS[:1])
    with _Server(_ok) as server:
        rc = _shadow(server, src, "--hash", "income", "--salt", "s")
    assert rc == 0
    assert _payload(server.requests[0])["income"] == hashlib.sha256(b"s:41000").hexdigest()
    assert "hashing without --salt" not in capsys.readouterr().out


def test_case_e_shadow11_no_hash_prints_note_and_sends_values_as_is(tmp_path: Path, capsys) -> None:
    # E-shadow-11
    src = _write_csv(tmp_path, HEADER, ROWS[:2])
    with _Server(_ok) as server:
        rc = _shadow(server, src)
    out = capsys.readouterr().out
    assert rc == 0
    assert "no --hash columns given; ALL values will be sent as-is" in out
    assert [_payload(r) for r in server.requests] == [
        {"applicant_id": "A-1", "income": "41000", "decision": "deny"},
        {"applicant_id": "A-2", "income": "88000", "decision": "approve"},
    ]


def test_case_e_shadow13_long_row_is_a_failed_row_and_run_continues(tmp_path: Path, capsys) -> None:
    # E-shadow-13 (SUSPECT; regression test in tests/test_case_list_k.py:
    # test_case_e_shadow13_long_row_is_a_failed_row)
    src = tmp_path / "long.csv"
    src.write_text("a,b\n1,2\n3,4,5\n6,7\n", encoding="utf-8")
    with _Server(_ok) as server:
        rc = _shadow(server, src)
    out = capsys.readouterr().out
    assert rc == 1
    assert len(server.requests) == 2
    assert "done: 2 sealed, 1 failed" in out
    res = _results(src)
    assert res[2][1] == "failed"
    assert "1 more cells than the header" in res[2][4]


def test_case_e_shadow14_short_row_sends_null_and_hashes_empty_text(tmp_path: Path) -> None:
    # E-shadow-14
    src = tmp_path / "short.csv"
    src.write_text("a,b,c\n1\n", encoding="utf-8")
    with _Server(_ok) as server:
        rc = _shadow(server, src, "--hash", "c")
    assert rc == 0
    sent = _payload(server.requests[0])
    assert sent["a"] == "1"
    assert sent["b"] is None
    assert sent["c"] == hashlib.sha256(b"").hexdigest()
    assert '"b":null' in _inner(server.requests[0]["body"])["payload_text"]


def test_case_e_shadow15_ai_output_column_not_in_header(tmp_path: Path, capsys) -> None:
    # E-shadow-15
    src = _write_csv(tmp_path, HEADER, ROWS[:1])
    with _Server(_ok) as server:
        rc = _shadow(server, src, "--ai-output-column", "answer")
    assert rc == 2
    assert "answer" in capsys.readouterr().err
    assert server.requests == []


def test_case_e_shadow16_ai_output_column_full_and_empty_cells(tmp_path: Path) -> None:
    # E-shadow-16
    src = _write_csv(tmp_path, ["id", "answer"], [["1", "The loan is denied."], ["2", ""]])
    with _Server(_ok) as server:
        rc = _shadow(server, src, "--ai-output-column", "answer")
    assert rc == 0
    first, second = (_inner(r["body"]) for r in server.requests)
    assert first["ai_output_text"] == "The loan is denied."
    assert "ai_output_text" not in second
    assert json.loads(second["payload_text"]) == {"id": "2", "answer": ""}  # still sealed


@pytest.mark.parametrize("limit", ["0", "-3"])
def test_case_e_shadow18_limit_zero_or_negative_processes_all_rows(
    tmp_path: Path, limit: str
) -> None:
    # E-shadow-18
    src = _write_csv(tmp_path, HEADER, ROWS)
    with _Server(_ok) as server:
        rc = _shadow(server, src, "--limit", limit)
    assert rc == 0
    assert len(server.requests) == 3


@pytest.mark.parametrize("count,extra", [(5000, []), (5001, ["--yes"])])
def test_case_e_shadow20_trial_cap_boundary_proceeds(
    tmp_path: Path, count: int, extra: list[str]
) -> None:
    # E-shadow-20 (in-process transport: 5000 rows through the real client)
    src = _write_csv(tmp_path, ["id"], [[str(i)] for i in range(count)])
    sent = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(1)
        return httpx.Response(200, json=make_execute_response())

    real_init = VerdifaxClient.__init__

    def init(self, *a, **kw):
        kw["transport"] = httpx.MockTransport(handler)
        real_init(self, *a, **kw)

    with mock.patch.object(VerdifaxClient, "__init__", init):
        rc = cli.main(
            ["shadow", str(src), "--base-url", "http://127.0.0.1:9", "--key", "k", *extra]
        )
    assert rc == 0
    assert len(sent) == count


def test_case_e_shadow20_over_cap_without_yes_still_stops(tmp_path: Path, capsys) -> None:
    # E-shadow-20 (contrast: 5001 rows without --yes stop before anything is sent)
    src = _write_csv(tmp_path, ["id"], [[str(i)] for i in range(5001)])
    with _Server(_ok) as server:
        rc = _shadow(server, src)
    assert rc == 2
    assert "exceeds the trial cap of 5000" in capsys.readouterr().err
    assert server.requests == []


def test_case_e_shadow21_signing_key_file_missing_unreadable_or_not_base64(
    tmp_path: Path, capsys
) -> None:
    # E-shadow-21
    src = _write_csv(tmp_path, HEADER, ROWS[:1])
    unreadable = tmp_path / "locked.key"
    unreadable.write_text(base64.b64encode(b"\x01" * 32).decode())
    unreadable.chmod(0)
    notb64 = tmp_path / "bad.key"
    notb64.write_text("this is not base64!!")
    try:
        for path in (tmp_path / "missing.key", unreadable, notb64):
            with _Server(_ok) as server:
                rc = _shadow(server, src, "--signing-key-file", str(path))
            err = capsys.readouterr().err
            assert rc == 2, path
            assert f"cannot read a base64 key from {path}" in err
            assert server.requests == []
    finally:
        unreadable.chmod(0o600)


def test_case_e_shadow22_signing_key_wrong_length(tmp_path: Path, capsys) -> None:
    # E-shadow-22
    src = _write_csv(tmp_path, HEADER, ROWS[:1])
    key = tmp_path / "short.key"
    key.write_text(base64.b64encode(b"\x01" * 16).decode())
    with _Server(_ok) as server:
        rc = _shadow(server, src, "--signing-key-file", str(key))
    err = capsys.readouterr().err
    assert rc == 2
    assert "error: signing_key must be the 32 raw bytes of an Ed25519 private key" in err
    assert server.requests == []


def test_case_e_shadow23_good_signing_key_signs_every_row(tmp_path: Path) -> None:
    # E-shadow-23
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization

    seed = b"\x07" * 32
    pub = (
        Ed25519PrivateKey.from_private_bytes(seed)
        .public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )
    key = tmp_path / "good.key"
    key.write_text(base64.b64encode(seed).decode() + "\n")
    src = _write_csv(tmp_path, HEADER, ROWS)
    with _Server(_ok) as server:
        rc = _shadow(server, src, "--signing-key-file", str(key))
    assert rc == 0
    assert len(server.requests) == 3
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    verifier = Ed25519PublicKey.from_public_bytes(pub)
    for r in server.requests:
        body = r["body"]
        assert set(body) == {"signed_request", "request_signature"}
        sig = base64.b64decode(body["request_signature"]["signature"])
        assert len(sig) == 64
        text = body["signed_request"].encode("utf-8")
        request = json.loads(text)
        meta = body["request_signature"]
        preimage = b"\x00".join(
            [
                b"verdifax.request.v2",
                hashlib.sha256(text).hexdigest().encode(),
                hashlib.sha256(request["payload_text"].encode("utf-8")).hexdigest().encode(),
                request["program_id"].encode(),
                request["route_id"].encode(),
                request["registry_record_hash"].encode(),
                b"",
                b"verdifax.job.v1",
                b"",
                b"",
                b"",
                b"",
                b"false",
                meta["signed_at"].encode(),
                meta["nonce"].encode(),
            ]
        )
        verifier.verify(sig, preimage)  # raises InvalidSignature on a wrong key


def _settings_spy() -> tuple[list[tuple[str, Optional[str]]], Any]:
    seen: list[tuple[str, Optional[str]]] = []
    real_init = VerdifaxClient.__init__

    def init(self, *a, **kw):
        kw["transport"] = httpx.MockTransport(
            lambda req: httpx.Response(200, json=make_execute_response())
        )
        real_init(self, *a, **kw)
        seen.append((self.base_url, self.api_key))

    return seen, mock.patch.object(VerdifaxClient, "__init__", init)


def test_case_e_shadow24_base_url_and_key_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # E-shadow-24
    src = _write_csv(tmp_path, HEADER, ROWS[:1])
    seen, patch = _settings_spy()
    with patch:
        # nothing set: production, no key
        cli.main(["shadow", str(src)])
        monkeypatch.setenv("VERDIFAX_API_URL", "http://api-url.invalid")
        monkeypatch.setenv("VERDIFAX_API_KEY", "env-key")
        cli.main(["shadow", str(src)])
        monkeypatch.setenv("VERDIFAX_BASE_URL", "http://base-url.invalid")
        cli.main(["shadow", str(src)])
        cli.main(["shadow", str(src), "--base-url", "http://flag.invalid", "--key", "flag-key"])
    assert seen == [
        ("https://api.verdifax.com", None),
        ("http://api-url.invalid", "env-key"),
        ("http://base-url.invalid", "env-key"),
        ("http://flag.invalid", "flag-key"),
    ]


def test_case_e_shadow24_key_reaches_the_wire(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # E-shadow-24 (the env key and the env base URL on a real call)
    src = _write_csv(tmp_path, HEADER, ROWS[:1])
    with _Server(_ok) as server:
        monkeypatch.setenv("VERDIFAX_BASE_URL", server.url)
        monkeypatch.setenv("VERDIFAX_API_KEY", "env-key")
        rc = cli.main(["shadow", str(src)])
    assert rc == 0
    assert server.requests[0]["headers"]["x-verdifax-key"] == "env-key"
    assert server.requests[0]["path"] == "/execute"


def test_case_e_shadow25_default_route_is_shadow_plus_today(tmp_path: Path) -> None:
    # E-shadow-25
    src = _write_csv(tmp_path, HEADER, ROWS[:1])
    with _Server(_ok) as server:
        rc = _shadow(server, src)
    assert rc == 0
    assert (
        _inner(server.requests[0]["body"])["route_id"] == "shadow-" + _dt.date.today().isoformat()
    )


@pytest.mark.parametrize("route", ["région", "r" * 300])
def test_case_e_shadow26_refused_route_fails_every_row(tmp_path: Path, capsys, route: str) -> None:
    # E-shadow-26
    src = _write_csv(tmp_path, HEADER, ROWS)
    with _Server(_ok) as server:
        rc = _shadow(server, src, "--route", route)
    assert rc == 1
    assert server.requests == []
    res = _results(src)[1:]
    assert [r[1] for r in res] == ["failed"] * 3
    assert all("route_id" in r[4] for r in res)
    assert "done: 0 sealed, 3 failed" in capsys.readouterr().out


def test_case_e_shadow28_one_refused_row_later_rows_still_run(tmp_path: Path, capsys) -> None:
    # E-shadow-28
    def answer(i: int, info: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        if i == 1:
            return 400, {"error": "payload refused for this test"}
        return _ok(i, info)

    src = _write_csv(tmp_path, HEADER, ROWS)
    with _Server(answer) as server:
        rc = _shadow(server, src)
    assert rc == 1
    assert len(server.requests) == 3
    res = _results(src)[1:]
    assert [r[1] for r in res] == ["sealed", "failed", "sealed"]
    assert "payload refused for this test" in res[1][4]
    assert res[0][2] == "100" and res[2][2] == "102"


def test_case_e_shadow28_unreachable_server_rows_failed(tmp_path: Path) -> None:
    # E-shadow-28 (unreachable: a closed port on 127.0.0.1)
    with _Server(_ok) as server:
        closed = server.url
    src = _write_csv(tmp_path, HEADER, ROWS[:2])
    rc = cli.main(["shadow", str(src), "--base-url", closed, "--key", "k"])
    assert rc == 1
    res = _results(src)[1:]
    assert [r[1] for r in res] == ["failed", "failed"]
    assert all("failed to reach API" in r[4] for r in res)


def test_case_e_shadow29_trial_quota_stops_at_once(tmp_path: Path, capsys) -> None:
    # E-shadow-29
    def answer(i: int, info: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        if i == 1:
            return 429, {
                "ok": False,
                "error": "trial_quota_exceeded",
                "message": "cap reached",
                "limit": 5000,
                "used": 5000,
                "window_days": 30,
            }
        return _ok(i, info)

    src = _write_csv(tmp_path, HEADER, ROWS + [["A-4", "1", "deny"]])
    with _Server(answer) as server:
        rc = _shadow(server, src)
    out = capsys.readouterr().out
    assert rc == 1
    assert len(server.requests) == 2  # stopped at once, a 429 POST is not retried
    assert "trial quota reached; stopping" in out
    res = _results(src)[1:]
    assert [r[1] for r in res] == ["sealed", "failed"]
    assert res[0][2] == "100"


def test_case_e_shadow30_progress_line_counts_rows_processed(tmp_path: Path, capsys) -> None:
    # E-shadow-30 (SUSPECT; regression test in tests/test_case_list_k.py:
    # test_case_e_shadow30_progress_counts_rows_processed)
    def answer(i: int, info: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        if i % 10 == 0:
            return 400, {"error": "refused"}
        return _ok(i, info)

    src = _write_csv(tmp_path, ["id"], [[str(i)] for i in range(50)])
    with _Server(answer) as server:
        rc = _shadow(server, src)
    out = capsys.readouterr().out
    assert rc == 1
    assert "50/50 rows processed (45 sealed, 5 failed)" in out
    assert "rows sealed" not in out


def test_case_e_shadow31_results_file_overwritten(tmp_path: Path) -> None:
    # E-shadow-31
    src = _write_csv(tmp_path, HEADER, ROWS[:1])
    out = src.with_suffix(src.suffix + ".verdifax-results.csv")
    out.write_text("old,junk\n" * 20, encoding="utf-8")
    with _Server(_ok) as server:
        rc = _shadow(server, src)
    assert rc == 0
    res = _results(src)
    assert res[0] == ["row_index", "status", "run_id", "manifest_hash", "error"]
    assert len(res) == 2
    assert "junk" not in out.read_text()


# ── SDK transport parity rows (Python side) ─────────────────────────────────


def test_case_e_par01_every_trailing_slash_removed() -> None:
    # E-par-01
    with _Server(lambda i, info: (200, {"status": "ok"})) as server:
        c = VerdifaxClient(base_url=server.url + "///")
        assert c.base_url == server.url
        c.health()
        c.close()
    assert server.requests[0]["path"] == "/health"


def test_case_e_par02_path_prefix_kept() -> None:
    # E-par-02
    with _Server(lambda i, info: (200, {"status": "ok"})) as server:
        with VerdifaxClient(base_url=server.url + "/verdifax") as c:
            c.health()
    assert server.requests[0]["path"] == "/verdifax/health"


def test_case_e_par03_empty_base_url_uses_env_then_production(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # E-par-03
    assert VerdifaxClient(base_url="").base_url == "https://api.verdifax.com"
    monkeypatch.setenv("VERDIFAX_BASE_URL", "http://env.invalid")
    assert VerdifaxClient(base_url="").base_url == "http://env.invalid"


def test_case_e_par04_constructor_without_key_uses_env_key(monkeypatch: pytest.MonkeyPatch) -> None:
    # E-par-04 (Python half: the constructor reads VERDIFAX_API_KEY)
    monkeypatch.setenv("VERDIFAX_API_KEY", "env-key")
    with _Server(lambda i, info: (200, {"status": "ok"})) as server:
        with VerdifaxClient(base_url=server.url) as c:
            c.health()
    assert server.requests[0]["headers"].get("x-verdifax-key") == "env-key"


def test_case_e_par07_max_retries_zero_turns_retries_off() -> None:
    # E-par-07
    with _Server(lambda i, info: (503, {"error": "busy"})) as server:
        with VerdifaxClient(base_url=server.url, max_retries=0, retry_base_delay=0) as c:
            with pytest.raises(APIError):
                c.health()
    assert len(server.requests) == 1


def test_case_e_par08_retry_base_delay_zero_means_no_wait() -> None:
    # E-par-08
    import time

    with _Server(lambda i, info: (503, {"error": "busy"})) as server:
        with VerdifaxClient(base_url=server.url, max_retries=3, retry_base_delay=0) as c:
            start = time.monotonic()
            with pytest.raises(APIError):
                c.health()
            elapsed = time.monotonic() - start
    assert len(server.requests) == 4
    assert elapsed < 1.0


@pytest.mark.parametrize("delay", [-1, -0.001, float("nan")])
def test_case_e_par09_negative_retry_base_delay_refused(delay: float) -> None:
    # E-par-09 (SUSPECT; regression test in tests/test_case_list_k.py:
    # test_case_e_par09_negative_retry_base_delay_refused)
    with pytest.raises(ValidationError):
        VerdifaxClient(base_url="http://127.0.0.1:9", retry_base_delay=delay)
    with pytest.raises(ValidationError):
        AsyncVerdifaxClient(base_url="http://127.0.0.1:9", retry_base_delay=delay)


@pytest.mark.parametrize(
    "name,value",
    [
        ("VERDIFAX_TIMEOUT_MS", "5000ms"),
        ("VERDIFAX_TIMEOUT_MS", "1.5"),
        ("VERDIFAX_MAX_RETRIES", "1.5"),
        ("VERDIFAX_MAX_RETRIES", "3x"),
    ],
)
def test_case_e_par13_env_numbers_with_trailing_text_refused(
    monkeypatch: pytest.MonkeyPatch, name: str, value: str
) -> None:
    # E-par-13 (Python side: refused)
    monkeypatch.setenv(name, value)
    with pytest.raises((ValueError, VerdifaxError)):
        verdifax.from_env()


def test_case_e_par15_stage_refusal_exposes_stage() -> None:
    # E-par-15 (Python side: StageError with .stage)
    with _Server(lambda i, info: (422, {"error": "denied", "error_stage": "PEPG"})) as server:
        with VerdifaxClient(base_url=server.url, api_key="k") as c:
            with pytest.raises(StageError) as ei:
                c.attest(
                    payload="x", program_id=PROGRAM_ID, route_id="r", registry_record_hash=REGISTRY
                )
    assert ei.value.stage == "PEPG"
    assert ei.value.response_body["error_stage"] == "PEPG"


def test_case_e_par17_message_then_detail() -> None:
    # E-par-17 (Python side: "message", then "detail")
    answers = [(400, {"message": "from message"}), (400, {"detail": "from detail"})]
    with _Server(lambda i, info: answers[i]) as server:
        with VerdifaxClient(base_url=server.url, api_key="k", max_retries=0) as c:
            with pytest.raises(APIError, match="from message"):
                c.health()
            with pytest.raises(APIError, match="from detail"):
                c.health()


def test_case_e_par18_error_code_readable() -> None:
    # E-par-18 (Python side: response_body keeps error_code and the extra fields)
    with _Server(
        lambda i, info: (429, {"error": "trial_quota_exceeded", "limit": 5000, "used": 5000})
    ) as server:
        with VerdifaxClient(base_url=server.url, api_key="k") as c:
            with pytest.raises(APIError) as ei:
                c.attest(
                    payload="x", program_id=PROGRAM_ID, route_id="r", registry_record_hash=REGISTRY
                )
    assert ei.value.response_body == {"error": "trial_quota_exceeded", "limit": 5000, "used": 5000}
    assert ei.value.status_code == 429


def test_case_e_par19_empty_user_agent_sends_default() -> None:
    # E-par-19 (Python side: "" sends the default)
    with _Server(lambda i, info: (200, {"status": "ok"})) as server:
        with VerdifaxClient(base_url=server.url, user_agent="") as c:
            c.health()
    assert server.requests[0]["headers"]["user-agent"] == f"verdifax-python/{verdifax.__version__}"


def test_case_e_par22_validation_error_is_one_catchable_type() -> None:
    # E-par-22 (Python side: ValidationError, a VerdifaxError, and no request)
    with _Server(_ok) as server:
        with VerdifaxClient(base_url=server.url, api_key="k") as c:
            with pytest.raises(ValidationError) as ei:
                c.attest(
                    payload="x", program_id="nothex", route_id="r", registry_record_hash=REGISTRY
                )
    assert isinstance(ei.value, VerdifaxError)
    assert server.requests == []


def test_case_e_par23_very_large_id_sent_in_full() -> None:
    # E-par-23 (Python side: any size is sent)
    big = 2**60 + 1
    with _Server(lambda i, info: (404, {"error": "not found"})) as server:
        with VerdifaxClient(base_url=server.url, api_key="k") as c:
            with pytest.raises(APIError):
                c.get_run(big)
    assert server.requests[0]["path"] == f"/runs/{big}"


def test_case_e_par12_each_try_gets_its_own_timeout() -> None:
    # E-par-12 (Python side: a GET that keeps timing out is tried
    # max_retries + 1 times, each with the full timeout)
    import time

    def slow(i: int, info: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        time.sleep(0.6)
        return 200, {"status": "ok"}

    with _Server(slow) as server:
        with VerdifaxClient(
            base_url=server.url, timeout=0.2, max_retries=2, retry_base_delay=0
        ) as c:
            with pytest.raises(VerdifaxError):
                c.health()
        time.sleep(0.7)
    assert len(server.requests) == 3


def test_case_e_par14_from_env_explicit_arguments_beat_the_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # E-par-14 (Python side: from_env takes overrides)
    monkeypatch.setenv("VERDIFAX_BASE_URL", "http://env.invalid")
    monkeypatch.setenv("VERDIFAX_API_KEY", "env-key")
    monkeypatch.setenv("VERDIFAX_TIMEOUT_MS", "5000")
    c = verdifax.from_env(base_url="http://arg.invalid", api_key="arg-key", timeout=7.0)
    assert (c.base_url, c.api_key, c.timeout) == ("http://arg.invalid", "arg-key", 7.0)


def test_case_e_par20_audit_pdf_goes_through_the_retried_get() -> None:
    # E-par-20 (Python side: the audit PDF GET is retried like any GET)
    def answer(i: int, info: dict[str, Any]) -> tuple[int, Any]:
        if i == 0:
            return 503, {"error": "busy"}
        return 200, b"%PDF-1.7 test"

    with _Server(answer) as server:
        with VerdifaxClient(base_url=server.url, api_key="k", retry_base_delay=0) as c:
            pdf = c.download_audit_pdf(7)
    assert pdf == b"%PDF-1.7 test"
    assert [r["method"] for r in server.requests] == ["GET", "GET"]
    assert server.requests[0]["path"].startswith("/runs/7/report.pdf")


@pytest.mark.parametrize("bad", [1.5, float("nan"), "7", "../account", 0, -1, True])
def test_case_e_par21_bad_run_id_refused_before_sending(bad: Any) -> None:
    # E-par-21 (Python side: refused before sending)
    with _Server(_ok) as server:
        with VerdifaxClient(base_url=server.url, api_key="k") as c:
            with pytest.raises(ValidationError):
                c.get_run(bad)
    assert server.requests == []
