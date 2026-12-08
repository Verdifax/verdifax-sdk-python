"""The rule in force: the policy change a record or receipt was decided under.

Every decision Verdifax seals names the change (``activation_hash``) of the
policy in force, so a reader can match it to that change in the policy
history. A refusal for missing fields sealed before round 64 names none on
the receipt itself; its receipt context, or the history, gives it. This
module reads the documents as the server sent them and makes no request.
``verdifax-verify`` stays the check: it verifies the history and the
receipt, which this helper does not.
"""

from __future__ import annotations

import json
import re
from typing import Any, Mapping, Optional, Sequence, TypedDict

from .exceptions import ValidationError, VerdifaxError

ACTIVATION_FORM = "verdifax.policy.activation.v1"
GAP_KEY = "attestation_gap_receipt"
_TIME = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})"
    r"(?:\.([0-9]{1,9}))?(?:(Z)|([+-])([0-9]{2}):([0-9]{2}))",
    re.ASCII,
)


class RuleInForce(TypedDict):
    """One decision and the policy change it was made under.

    ``policy`` is ``account``, ``key``, or ``""`` when nothing says which.
    ``found_by`` is ``record``, ``receipt_context``, ``receipt`` or
    ``policy_history``. ``sequence``, ``chain_id`` and ``activated_at`` come
    from the policy history when it holds the change, and are ``None``
    otherwise.
    """

    policy: str
    activation_hash: str
    policy_hash: str
    fired_rule_id: str
    outcome: str
    found_by: str
    sequence: Optional[int]
    chain_id: Optional[str]
    activated_at: Optional[str]


def _instant(text: Any) -> Optional[int]:
    """An RFC 3339 time as nanoseconds since 1970, or ``None``."""
    if not isinstance(text, str):
        return None
    m = _TIME.fullmatch(text)
    if m is None:
        return None
    year, month, day, hour, minute, second = (int(m.group(i)) for i in range(1, 7))
    if not (1 <= month <= 12 and 1 <= day <= 31 and hour <= 23 and minute <= 59 and second <= 60):
        return None
    # Days from the civil date (proleptic Gregorian), so no library rounds
    # the nanoseconds.
    y = year - (1 if month <= 2 else 0)
    era = y // 400
    yoe = y - era * 400
    doy = (153 * (month + (-3 if month > 2 else 9)) + 2) // 5 + day - 1
    doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
    days = era * 146097 + doe - 719468
    seconds = days * 86400 + hour * 3600 + minute * 60 + second
    if m.group(8) is None:
        offset = int(m.group(10)) * 3600 + int(m.group(11)) * 60
        seconds -= offset if m.group(9) == "+" else -offset
    nanos = int((m.group(7) or "").ljust(9, "0"))
    return seconds * 1_000_000_000 + nanos


def _text(value: Any) -> str:
    return value if isinstance(value, str) else ""


def _decision(policy: str, binding: Mapping[str, Any], found_by: str) -> RuleInForce:
    return {
        "policy": policy,
        "activation_hash": _text(binding.get("activation_hash")),
        "policy_hash": _text(binding.get("policy_hash")),
        "fired_rule_id": _text(binding.get("fired_rule_id")),
        "outcome": _text(binding.get("outcome")),
        "found_by": found_by,
        "sequence": None,
        "chain_id": None,
        "activated_at": None,
    }


def _bindings(holder: Mapping[str, Any], account_key: str, key_key: str) -> list[tuple[str, Any]]:
    return [("account", holder.get(account_key)), ("key", holder.get(key_key))]


def _changes(policy_history: Any) -> list[Mapping[str, Any]]:
    if policy_history is None:
        return []
    if isinstance(policy_history, (str, bytes)):
        try:
            policy_history = json.loads(policy_history)
        except ValueError as exc:
            raise ValidationError(f"policy_history is text that is not JSON: {exc}") from None
    if not isinstance(policy_history, Sequence):
        raise ValidationError("policy_history must be a list, as get_policy_history returns it")
    return [
        item
        for item in policy_history
        if isinstance(item, Mapping) and item.get("format") == ACTIVATION_FORM
    ]


def _policy_of_chain(chain: Any) -> str:
    if isinstance(chain, str) and chain.startswith("account-"):
        return "account"
    if isinstance(chain, str) and chain.startswith("api-key-"):
        return "key"
    return ""


def _in_force(
    changes: list[Mapping[str, Any]], clock: Optional[int], text: Any
) -> Mapping[str, Any]:
    if clock is None:
        raise VerdifaxError(f"the refusal's gap_clock {text!r} is not an RFC 3339 time")
    in_force: Optional[Mapping[str, Any]] = None
    for change in changes:
        at = _instant(change.get("activated_at"))
        if at is not None and at <= clock:
            in_force = change
    if in_force is None:
        raise VerdifaxError(
            f"no change in this history was in force at the refusal's clock, {text}"
        )
    return in_force


def _gap_decision(
    gap: Mapping[str, Any],
    context: Mapping[str, Any],
    changes: list[Mapping[str, Any]],
    given: bool,
) -> RuleInForce:
    policy_hash = _text(gap.get("policy_hash"))
    sealed = _text(gap.get("activation_hash"))
    matched = [
        (policy, b)
        for policy, b in _bindings(context, "account_policy", "policy")
        if isinstance(b, Mapping)
        and b.get("policy_hash") == policy_hash
        and b.get("activation_hash")
    ]
    base = {"policy_hash": policy_hash, "fired_rule_id": "", "outcome": "attestation_gap"}
    if sealed:
        if matched and all(b.get("activation_hash") != sealed for _, b in matched):
            raise VerdifaxError(
                "the attestation-gap receipt seals another policy change than its receipt "
                "context names for the same policy"
            )
        policy = next((p for p, b in matched if b.get("activation_hash") == sealed), "")
        decision = _decision(policy, {**base, "activation_hash": sealed}, "receipt")
    elif matched:
        policy, b = matched[0]
        decision = _decision(
            policy, {**base, "activation_hash": b["activation_hash"]}, "receipt_context"
        )
    else:
        if not given:
            raise VerdifaxError(
                "this refusal for missing fields names no policy change; pass policy_history, "
                "the history of the policy it names, to find the change in force at its clock"
            )
        change = _in_force(changes, _instant(gap.get("gap_clock")), gap.get("gap_clock"))
        if change.get("policy_hash") != policy_hash:
            raise VerdifaxError(
                f"change {change.get('sequence')}, in force at the refusal's clock, put another "
                "policy in force than the refusal names"
            )
        decision = _decision(
            _policy_of_chain(change.get("chain_id")),
            {**base, "activation_hash": _text(change.get("activation_hash"))},
            "policy_history",
        )
    if decision["activation_hash"] and any(
        c.get("activation_hash") == decision["activation_hash"] for c in changes
    ):
        change = _in_force(changes, _instant(gap.get("gap_clock")), gap.get("gap_clock"))
        if change.get("activation_hash") != decision["activation_hash"]:
            raise VerdifaxError(
                f"the refusal was made under another change than change {change.get('sequence')}, "
                "the one in force at its clock"
            )
    return decision


def rule_in_force(document: Any, policy_history: Any = None) -> list[RuleInForce]:
    """The policy change each decision in a record or receipt was made under.

    ``document`` is a record bundle, as :meth:`VerdifaxClient.get_run_artifacts`
    returns it (text or parsed), whose ``epa`` section seals the key's
    ``policy_gate`` and the account's ``account_policy_gate``; or a receipt
    answer, such as :meth:`VerdifaxClient.get_deny_receipt` returns, whose
    ``receipt_context`` seals each decision. A refusal for missing fields
    (``attestation_gap_receipt``) gives one decision: the change it seals,
    or the one its receipt context names for the same policy, or, for a
    receipt that names none, the change in force at its ``gap_clock`` in
    ``policy_history``, which is then required.

    ``policy_history`` is optional otherwise: the list
    :meth:`VerdifaxClient.get_policy_history` or
    :meth:`VerdifaxClient.get_account_policy_history` returns. When it holds
    a decision's change, the answer adds the change's ``sequence``,
    ``chain_id`` and ``activated_at``. A decision under the built-in policy
    names no change and is left out. ``verdifax-verify`` stays the check of
    the history and the records; this helper only reads them.

    Returns:
        Each decision that names its change, the account's first.

    Raises:
        ValidationError: If ``document`` is neither a record nor a receipt
            answer, or ``policy_history`` is not a list.
        VerdifaxError: If the refusal's change cannot be told without a
            history, its context names another change for the same policy,
            or the history shows another change in force at its clock.
    """
    if isinstance(document, (str, bytes)):
        try:
            document = json.loads(document)
        except ValueError as exc:
            raise ValidationError("document is not JSON") from exc
    if not isinstance(document, Mapping):
        raise ValidationError("document must be a record bundle or a receipt answer")
    given = policy_history is not None
    changes = _changes(policy_history)
    out: list[RuleInForce] = []
    if isinstance(document.get("epa"), Mapping):
        for policy, gate in _bindings(document["epa"], "account_policy_gate", "policy_gate"):
            if isinstance(gate, Mapping) and gate.get("activation_hash"):
                out.append(_decision(policy, gate, "record"))
    elif isinstance(document.get("receipt_context"), Mapping):
        context = document["receipt_context"]
        gap = document.get(GAP_KEY)
        if isinstance(gap, Mapping):
            out.append(_gap_decision(gap, context, changes, given))
        else:
            for policy, b in _bindings(context, "account_policy", "policy"):
                if isinstance(b, Mapping) and b.get("activation_hash"):
                    out.append(_decision(policy, b, "receipt_context"))
    else:
        raise ValidationError(
            "document must be a record bundle (with an epa section) or a receipt answer "
            "(with a receipt_context)"
        )
    for decision in out:
        for change in changes:
            if change.get("activation_hash") == decision["activation_hash"]:
                sequence = change.get("sequence")
                decision["sequence"] = (
                    sequence
                    if isinstance(sequence, int) and not isinstance(sequence, bool)
                    else None
                )
                decision["chain_id"] = _text(change.get("chain_id")) or None
                decision["activated_at"] = _text(change.get("activated_at")) or None
                if not decision["policy"]:
                    decision["policy"] = _policy_of_chain(change.get("chain_id"))
    return out
