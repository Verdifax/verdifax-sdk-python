"""SDK 1.17 part 2: the board summary and response-time routes, the round 64
target records, and the rule in force.

The route answers come from ``sdk-board-summary-vector.json``, built by the
orchestrator's own types and counting code, and the rule-in-force cases from
``sdk-rule-in-force-vector.json``; the four SDKs read both. Requests go to
``httpx.MockTransport``, so nothing reaches the network.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

import verdifax
from tests.test_jobs import async_client, sync_client
from verdifax import APIError, ValidationError, VerdifaxError, rule_in_force

HERE = Path(__file__).parent
BOARD = json.loads((HERE / "sdk-board-summary-vector.json").read_text(encoding="utf-8"))
RULE = json.loads((HERE / "sdk-rule-in-force-vector.json").read_text(encoding="utf-8"))
PDF = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\nbody"


class Fake:
    """Answers one route with a fixed body and records what was asked."""

    def __init__(self, body: Any = None, status: int = 200, content: bytes | None = None) -> None:
        self.seen: list[httpx.Request] = []
        self.body, self.status, self.content = body, status, content

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.seen.append(request)
        if self.content is not None:
            return httpx.Response(
                self.status, content=self.content, headers={"Content-Type": "application/pdf"}
            )
        return httpx.Response(self.status, json=self.body)

    def last(self) -> httpx.Request:
        return self.seen[-1]


# ── create_summary ────────────────────────────────────────────────────────────


@pytest.mark.parametrize("name, status", [("create_answer", 201), ("reused_answer", 200)])
def test_create_summary_sends_exactly_the_period_and_returns_the_answer_as_sent(name, status):
    fake = Fake(BOARD[name], status)
    answer = sync_client(fake).create_summary("2026-11-01T00:00:00Z", "2026-11-02T00:00:00Z")
    request = fake.last()
    assert (request.method, request.url.path) == ("POST", "/account/summaries")
    assert json.loads(request.content) == {
        "from": "2026-11-01T00:00:00Z",
        "to": "2026-11-02T00:00:00Z",
    }
    assert answer == BOARD[name]
    assert answer["reused"] is (status == 200)
    assert answer["summary"]["summary_hash"] == BOARD["summary"]["summary_hash"]


@pytest.mark.parametrize("args", [("", "2026-11-02T00:00:00Z"), ("2026-11-01T00:00:00Z", None)])
def test_create_summary_refuses_a_missing_time_before_sending(args):
    fake = Fake(BOARD["create_answer"])
    with pytest.raises(ValidationError):
        sync_client(fake).create_summary(*args)
    assert fake.seen == []


def broken(change: Any) -> dict[str, Any]:
    answer = json.loads(json.dumps(BOARD["create_answer"]))
    change(answer)
    result: dict[str, Any] = answer
    return result


@pytest.mark.parametrize(
    "answer",
    [
        broken(lambda a: a.__setitem__("id", 0)),
        broken(lambda a: a.__setitem__("id", True)),
        broken(lambda a: a.pop("reused")),
        broken(lambda a: a["summary"].__setitem__("format", "verdifax.period-summary.v2")),
        broken(lambda a: a["summary"].__setitem__("summary_hash", "A" * 64)),
        broken(lambda a: a.__setitem__("summary", None)),
    ],
    ids=["id 0", "id true", "no reused", "another format", "a bad hash", "no summary"],
)
def test_create_summary_refuses_an_answer_that_is_not_a_summary(answer):
    with pytest.raises(VerdifaxError):
        sync_client(Fake(answer, 201)).create_summary(
            "2026-11-01T00:00:00Z", "2026-11-02T00:00:00Z"
        )


# ── list, get, report ─────────────────────────────────────────────────────────


def test_list_summaries_sends_limit_only_when_given():
    fake = Fake(BOARD["list_answer"])
    client = sync_client(fake)
    assert client.list_summaries() == BOARD["list_answer"]
    assert fake.last().url.path == "/account/summaries" and not fake.last().url.query
    client.list_summaries(limit=5)
    assert dict(fake.last().url.params) == {"limit": "5"}


@pytest.mark.parametrize("limit", [0, -1, True, "5"])
def test_list_summaries_refuses_a_bad_limit(limit):
    fake = Fake(BOARD["list_answer"])
    with pytest.raises(ValidationError):
        sync_client(fake).list_summaries(limit=limit)
    assert fake.seen == []


def test_list_summaries_refuses_an_answer_with_no_list():
    with pytest.raises(VerdifaxError):
        sync_client(Fake({"limit": 50})).list_summaries()


def test_get_summary_returns_the_sealed_statement_as_sent():
    fake = Fake(BOARD["summary"])
    assert sync_client(fake).get_summary(1) == BOARD["summary"]
    assert fake.last().url.path == "/account/summaries/1"
    with pytest.raises(VerdifaxError):
        sync_client(Fake(BOARD["response_times"])).get_summary(1)
    with pytest.raises(ValidationError):
        sync_client(Fake(BOARD["summary"])).get_summary(0)


def test_get_summary_head_returns_the_head_the_summary_names_as_sent():
    fake = Fake(BOARD["summary_head"])
    head = sync_client(fake).get_summary_head(4)
    assert head == BOARD["summary_head"]
    assert fake.last().url.path == "/account/summaries/4/head"
    assert head["head_statement_hash"] == BOARD["summary"]["head_statement_hash"]
    with pytest.raises(VerdifaxError):
        sync_client(Fake(BOARD["summary"])).get_summary_head(4)
    with pytest.raises(ValidationError):
        sync_client(Fake(BOARD["summary_head"])).get_summary_head(0)


def test_a_create_answer_whose_head_is_not_the_summarys_is_refused():
    answer = broken(lambda a: a["head"].__setitem__("sequence", 31))
    with pytest.raises(VerdifaxError, match="not the one its summary names"):
        sync_client(Fake(answer, 201)).create_summary(
            "2026-11-01T00:00:00Z", "2026-11-02T00:00:00Z"
        )


async def test_get_summary_head_async():
    fake = Fake(BOARD["summary_head"])
    async with async_client(fake) as client:
        assert await client.get_summary_head(4) == BOARD["summary_head"]
    assert fake.last().url.path == "/account/summaries/4/head"


def test_the_summary_report_is_the_pdf_bytes():
    fake = Fake(content=PDF)
    assert sync_client(fake).download_summary_report(3) == PDF
    assert fake.last().url.path == "/account/summaries/3/report.pdf"
    with pytest.raises(VerdifaxError, match="PDF"):
        sync_client(Fake(content=b"<html>")).download_summary_report(3)
    with pytest.raises(APIError):
        sync_client(Fake({"error": "no such summary"}, 404)).download_summary_report(3)


# ── get_response_times ────────────────────────────────────────────────────────


def test_response_times_sends_the_period_target_and_pack():
    fake = Fake(BOARD["response_times"])
    client = sync_client(fake)
    report = client.get_response_times("2026-11-01T00:00:00Z", "2026-11-02T00:00:00Z", 900, True)
    assert report == BOARD["response_times"]
    request = fake.last()
    assert request.url.path == "/account/signoffs/response-times"
    assert dict(request.url.params) == {
        "from": "2026-11-01T00:00:00Z",
        "to": "2026-11-02T00:00:00Z",
        "target": "900",
        "pack": "1",
    }
    client.get_response_times("2026-11-01T00:00:00Z", "2026-11-02T00:00:00Z")
    assert set(fake.last().url.params) == {"from", "to"}


@pytest.mark.parametrize(
    "target, pack",
    [(0, False), (31622401, False), (True, False), ("900", False), (None, 1)],
)
def test_response_times_refuses_a_bad_target_or_pack(target, pack):
    fake = Fake(BOARD["response_times"])
    with pytest.raises(ValidationError):
        sync_client(fake).get_response_times("a", "b", target, pack)
    assert fake.seen == []


def test_the_largest_target_is_366_days():
    fake = Fake(BOARD["response_times"])
    sync_client(fake).get_response_times("a", "b", 31622400)
    assert fake.last().url.params["target"] == "31622400"


def test_response_times_refuses_an_answer_that_is_not_the_report():
    with pytest.raises(VerdifaxError):
        sync_client(Fake(BOARD["summary"])).get_response_times("a", "b")


async def test_the_async_client_fetches_the_same_documents():
    async with async_client(Fake(BOARD["create_answer"], 201)) as client:
        assert (await client.create_summary("a", "b"))["id"] == 1
    async with async_client(Fake(BOARD["list_answer"])) as client:
        assert (await client.list_summaries(2))["limit"] == 50
    async with async_client(Fake(BOARD["summary"])) as client:
        assert (await client.get_summary(1))["format"] == "verdifax.period-summary.v1"
    async with async_client(Fake(content=PDF)) as client:
        assert await client.download_summary_report(1) == PDF
    async with async_client(Fake(BOARD["response_times"])) as client:
        report = await client.get_response_times("a", "b", pack=True)
        assert report["form"] == "verdifax.response-times.v1"


# ── the record types ──────────────────────────────────────────────────────────


def fits(document: dict[str, Any], kind: Any) -> bool:
    """Every key the type requires is there, and no key it does not name.

    The SDK's modules use postponed annotations, so a NotRequired key is
    told from its annotation's text rather than from ``__required_keys__``.
    """
    named = kind.__annotations__
    required = {k for k, v in named.items() if "NotRequired" not in str(v)}
    return required <= set(document) <= set(named)


def test_the_target_records_carry_the_fields_the_types_name():
    assert fits(BOARD["summary"], verdifax.PeriodSummary)
    assert "anchor" in BOARD["summary"]
    passed = BOARD["target_passed"]
    assert fits(passed, verdifax.SignOffTargetPassedRecord)
    assert passed["format"] == "verdifax.signoff-target-passed.v1"
    assert fits(BOARD["run_sealed"]["signoff_target"], verdifax.SealedTarget)
    assert fits(BOARD["receipt_context"]["response_target"], verdifax.SealedTarget)
    assert fits(BOARD["response_times"], verdifax.ResponseTimesReport)
    assert fits(BOARD["create_answer"], verdifax.SummaryAnswer)


def test_a_signoff_target_passed_event_never_counts_as_an_approval():
    entry = BOARD["run_sealed"]
    events = [
        {"id": "account-7/4", "data": {"kind": "run.sealed", "entry": entry}},
        {
            "id": "account-7/9",
            "data": {"kind": "signoff.target_passed", "entry": BOARD["target_passed"]},
        },
    ]
    assert verdifax.pending_signoffs(events) == [entry["run_id"]]


# ── rule in force (sdk-rule-in-force-vector.json) ─────────────────────────────


@pytest.mark.parametrize("case", RULE["cases"], ids=lambda c: c["name"])
@pytest.mark.parametrize("as_text", [False, True], ids=["object", "text"])
def test_rule_in_force_gives_the_vectors_answer(case, as_text):
    document = json.dumps(case["document"]) if as_text else case["document"]
    if case.get("expected_error"):
        with pytest.raises(VerdifaxError):
            rule_in_force(document, case["policy_history"])
    else:
        assert rule_in_force(document, case["policy_history"]) == case["expected"]


def test_rule_in_force_names_the_history_when_it_needs_one():
    case = next(c for c in RULE["cases"] if c["name"].startswith("a refusal that names no change"))
    with pytest.raises(VerdifaxError, match="policy_history"):
        rule_in_force(case["document"])


def test_rule_in_force_refuses_a_document_of_neither_shape_as_a_bad_argument():
    with pytest.raises(ValidationError):
        rule_in_force({"ok": True})
    with pytest.raises(ValidationError):
        rule_in_force("not json")
    with pytest.raises(ValidationError):
        rule_in_force({"epa": {}}, policy_history={"not": "a list"})


def test_rule_in_force_passes_over_history_items_that_are_not_changes():
    case = next(c for c in RULE["cases"] if c["name"].startswith("with the history"))
    # An item of another form that names the same change, after it, must not
    # give the change another place or time.
    other = {
        "format": "verdifax.restore-gap.v1",
        "activation_hash": "a1" * 32,
        "sequence": 99,
        "chain_id": "api-key-7",
        "activated_at": "2026-12-01T00:00:00Z",
    }
    history = [*case["policy_history"], other]
    assert rule_in_force(case["document"], history) == case["expected"]
    only_gap = [{"format": "verdifax.restore-gap.v1", "activated_at": "2026-11-10T00:00:00Z"}]
    with pytest.raises(VerdifaxError):
        rule_in_force(case["document"], only_gap)
