"""The board summary and response-time routes, shared by both clients.

Each is fetched and returned as the server sent it, typed. The SDK never
recounts them: ``verdifax-verify`` recounts a summary from the feed it was
counted over and checks it, and recomputes a response-time report. A figure
states what the feed shows, as measured; it never says a result was right,
late or slow. This module makes no request itself.
"""

from __future__ import annotations

import re
from typing import Any, NotRequired, Optional, TypedDict

from ._validation import validate_positive_id
from ._signals import FeedHead, feed_head
from .exceptions import ValidationError, VerdifaxError

SUMMARIES_PATH = "/account/summaries"
RESPONSE_TIMES_PATH = "/account/signoffs/response-times"
PERIOD_SUMMARY_FORM = "verdifax.period-summary.v1"
RESPONSE_TIMES_FORM = "verdifax.response-times.v1"
SIGNOFF_TARGET_PASSED_FORM = "verdifax.signoff-target-passed.v1"
MAX_TARGET_SECONDS = 366 * 24 * 3600
_HEX64 = re.compile(r"[0-9a-f]{64}", re.ASCII)


class SummaryFigure(TypedDict):
    """One figure of a period summary: its name, its value and the digest of the exact events it counts."""

    name: str
    value: int
    events_digest: str


# ``from`` is a Python keyword, so these two types are written in the
# functional form, which takes it as a key.
PeriodSummary = TypedDict(
    "PeriodSummary",
    {
        "format": str,
        "account": str,
        "from": str,
        "to": str,
        "counting_rules": str,
        "head_sequence": int,
        "head_hash": str,
        "head_statement_hash": str,
        "figures": list[SummaryFigure],
        "stated_at": str,
        "summary_hash": str,
        "anchor": NotRequired[dict[str, Any]],
    },
)
PeriodSummary.__doc__ = """``verdifax.period-summary.v1``: Verdifax's sealed count of an account's feed for a period.

It counts the feed up to the feed head ``head_sequence``, whose statement is
on the public log, under ``counting_rules``. Each figure names the digest of
the exact events it counts, so ``verdifax-verify`` recounts it from the
feed. A plain ``dict`` at run time, kept as the server sent it.
"""


class SummaryAnswer(TypedDict):
    """The answer of ``POST /account/summaries``: the summary, sealed now or already sealed (``reused``)."""

    id: int
    reused: bool
    summary: PeriodSummary
    #: The feed-head statement the summary counted up to, as put on the
    #: public log; save it beside the summary for ``--summary-head``.
    head: NotRequired[FeedHead]


class SealedTarget(TypedDict):
    """A response target the customer's policy declared and asked to seal.

    ``within`` seconds, compared with ``compare`` (``first_signoff``,
    ``first_approval`` or ``decision_in_force``), and ``notice`` (``event``,
    ``head`` or ``both``). It is ``signoff_target`` on a ``run.sealed``
    entry and ``response_target`` in a refused run's receipt context.
    """

    within: int
    compare: str
    notice: str


class SignOffTargetPassedRecord(TypedDict):
    """``verdifax.signoff-target-passed.v1``, the entry of a ``signoff.target_passed`` event.

    The target the policy declared passed (``deadline``) with no sign-off
    of the kind it compares on the public log. It states only that.
    """

    format: str
    result_kind: str
    run_id: int
    result_sequence: int
    result_hash: str
    source: str
    within: int
    compare: str
    notice: str
    start_basis: str
    start: str
    deadline: str
    statement: str
    stated_at: str
    signal: dict[str, Any]
    target_passed_hash: str
    anchor: NotRequired[dict[str, Any]]


ResponseTimesReport = TypedDict(
    "ResponseTimesReport",
    {
        "form": str,
        "account": str,
        "from": str,
        "to": str,
        "counting_rules": str,
        "request_target": NotRequired[int],
        "head_sequence": int,
        "head": Optional[dict[str, Any]],
        "results": list[dict[str, Any]],
        "aggregates": dict[str, Any],
        "feed": NotRequired[list[dict[str, Any]]],
    },
)
ResponseTimesReport.__doc__ = """``verdifax.response-times.v1``: each result's wait to its first sign-off,
first approval and decision in force, public-log times first with the sealed
record times beside, counted from the feed up to a feed head on the public
log. With ``pack`` it carries the ``feed`` it was counted from. A plain
``dict`` at run time, kept as the server sent it.
"""


def _time_text(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValidationError(f"{name} must be an RFC 3339 time, such as 2026-11-01T00:00:00Z")
    return value


def summary_body(from_: Any, to: Any) -> dict[str, str]:
    """The body of ``POST /account/summaries``: exactly ``from`` and ``to``."""
    return {"from": _time_text(from_, "from_"), "to": _time_text(to, "to")}


def _check_summary(summary: Any, source: str) -> None:
    if not isinstance(summary, dict) or summary.get("format") != PERIOD_SUMMARY_FORM:
        raise VerdifaxError(f"{source} is not a {PERIOD_SUMMARY_FORM} summary")
    if not isinstance(summary.get("summary_hash"), str) or not _HEX64.fullmatch(
        summary["summary_hash"]
    ):
        raise VerdifaxError(f"{source} carries no usable summary_hash")


def summary_answer(answer: Any) -> SummaryAnswer:
    """Check the answer of ``POST /account/summaries`` and return it as sent.

    Raises:
        VerdifaxError: If it has no positive ``id``, no ``reused`` flag, or no
            ``verdifax.period-summary.v1`` summary with its hash.
    """
    if not isinstance(answer, dict):
        raise VerdifaxError("POST /account/summaries did not return an object")
    ident = answer.get("id")
    if isinstance(ident, bool) or not isinstance(ident, int) or ident <= 0:
        raise VerdifaxError("POST /account/summaries returned no summary id")
    if not isinstance(answer.get("reused"), bool):
        raise VerdifaxError("POST /account/summaries did not say whether it reused a summary")
    _check_summary(answer.get("summary"), "the answer's summary")
    if answer.get("head") is not None:
        _check_summary_head(answer["head"], answer["summary"], "POST /account/summaries")
    result: SummaryAnswer = answer  # type: ignore[assignment]
    return result


def summary_list(answer: Any) -> dict[str, Any]:
    """Check the answer of ``GET /account/summaries`` and return it as sent."""
    if not isinstance(answer, dict) or not isinstance(answer.get("summaries"), list):
        raise VerdifaxError("GET /account/summaries returned no summaries list")
    return answer


def summary_document(answer: Any) -> PeriodSummary:
    """Check a summary read with ``GET /account/summaries/{id}`` and return it as sent."""
    _check_summary(answer, "GET /account/summaries/{id}")
    result: PeriodSummary = answer
    return result


def _check_summary_head(head: Any, summary: Any, source: str) -> FeedHead:
    checked = feed_head({"head": head}, source)
    if isinstance(summary, dict) and (
        checked["head_statement_hash"] != summary.get("head_statement_hash")
        or checked["sequence"] != summary.get("head_sequence")
        or checked["head_hash"] != summary.get("head_hash")
    ):
        raise VerdifaxError(f"{source} returned a head that is not the one its summary names")
    return checked


def summary_head_document(answer: Any) -> FeedHead:
    """Check a head read with ``GET /account/summaries/{id}/head`` and return it as sent.

    It is the feed-head statement (``verdifax.feed-head.v1``) the summary
    counted up to, as Verdifax put it on the public log. Give it to
    ``verdifax-verify --summary-head`` when the feed page you check no longer
    ends with it.
    """
    return _check_summary_head(answer, None, "GET /account/summaries/{id}/head")


def summary_path(id: Any, suffix: str = "") -> str:
    """``/account/summaries/{id}`` for a checked id."""
    validate_positive_id(id, "id")
    return f"{SUMMARIES_PATH}/{id}{suffix}"


def summary_limit(limit: Any) -> Optional[dict[str, int]]:
    """The query of ``GET /account/summaries``; ``None`` for the server's default."""
    if limit is None:
        return None
    validate_positive_id(limit, "limit")
    return {"limit": limit}


def pdf_bytes(content: bytes, source: str) -> bytes:
    """The bytes of a PDF the server sent.

    Raises:
        VerdifaxError: If they are not a PDF.
    """
    if not content.startswith(b"%PDF-"):
        raise VerdifaxError(f"{source} did not return a PDF")
    return content


def response_times_query(from_: Any, to: Any, target: Any, pack: Any) -> dict[str, Any]:
    """The query of ``GET /account/signoffs/response-times``.

    Raises:
        ValidationError: If ``from_`` or ``to`` is not a non-empty string,
            ``target`` is not a whole number of seconds from 1 to 31622400
            (366 days), or ``pack`` is not a ``bool``.
    """
    query: dict[str, Any] = {"from": _time_text(from_, "from_"), "to": _time_text(to, "to")}
    if target is not None:
        if (
            isinstance(target, bool)
            or not isinstance(target, int)
            or not (1 <= target <= MAX_TARGET_SECONDS)
        ):
            raise ValidationError(
                f"target must be a whole number of seconds from 1 to {MAX_TARGET_SECONDS}"
            )
        query["target"] = target
    if not isinstance(pack, bool):
        raise ValidationError("pack must be a bool")
    if pack:
        query["pack"] = "1"
    return query


def response_times_report(answer: Any) -> ResponseTimesReport:
    """Check the report's form and return it as sent.

    Raises:
        VerdifaxError: If it is not a ``verdifax.response-times.v1`` report.
    """
    if not isinstance(answer, dict) or answer.get("form") != RESPONSE_TIMES_FORM:
        raise VerdifaxError(f"the server's answer is not a {RESPONSE_TIMES_FORM} report")
    result: ResponseTimesReport = answer  # type: ignore[assignment]
    return result
