"""Round 64 additions shared by both clients: data use, the declared client,
the account stop, a member key's tool allowlist and the new feed records.

Verdifax seals each declaration as made and does not check it. A data-use
declaration is the customer's own short codes; its optional reference is a
keyed digest computed on the customer's machine, so the identifier itself is
never sent. This module makes no request itself: it checks arguments, builds
bodies and subjects, and checks what the server sealed against what was sent.
The shared vectors ``tests/sdk-data-use-vector.json`` and
``tests/sdk-account-stop-vector.json`` fix these answers for all four SDKs.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
from typing import TYPE_CHECKING, Any, Mapping, NotRequired, Optional, Sequence, TypedDict

from ._signing import owner_change_signature
from .exceptions import APIError, SignOffRefusedError, ValidationError, VerdifaxError

if TYPE_CHECKING:  # pragma: no cover
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

# ── data use (policy_context.data_use) ─────────────────────────────────────
DATA_USE_FIELDS = ("purpose", "basis", "categories", "reference")
DATA_USE_MAX_CATEGORIES = 20
# Matched against the whole text: a trailing newline is refused, as the
# server's RE2 pattern refuses it.
_DATA_USE_CODE = re.compile(r"[a-z0-9][a-z0-9._:-]{0,63}", re.ASCII)
_DATA_USE_REFERENCE = re.compile(r"hmac-sha256:[0-9a-f]{64}", re.ASCII)
HMAC_REFERENCE_PREFIX = "hmac-sha256:"
HMAC_REFERENCE_MIN_KEY_BYTES = 32


def _code(value: Any, what: str) -> str:
    if not isinstance(value, str) or not _DATA_USE_CODE.fullmatch(value):
        raise ValidationError(
            f"policy_context data_use {what} must be a code of lowercase letters, digits, "
            f"dots, underscores, colons and hyphens, 1 to 64 long, starting with a letter or "
            f"digit, got {value!r}"
        )
    return value


def validate_data_use(value: Any) -> dict[str, Any]:
    """Check a ``policy_context.data_use`` declaration as the server checks it, and return a copy.

    The declaration is the customer's own codes: ``purpose`` and ``basis``
    (required), ``categories`` (a list of at most 20 distinct codes) and an
    optional ``reference``, which is only ever ``hmac-sha256:`` and 64
    lowercase hex digits computed by :func:`hmac_sha256_reference` on your
    machine. A code is lowercase letters, digits, dots, underscores, colons
    and hyphens, 1 to 64 long, so no space or ``@`` can be written in one.
    An empty ``categories`` list or an empty ``reference`` is a value left
    out. Verdifax seals the declaration as made and does not check it.

    Raises:
        ValidationError: If the declaration is not a mapping, has another
            key, or a value is outside these forms.
    """
    if not isinstance(value, Mapping):
        raise ValidationError(
            f"policy_context data_use must be a mapping, got {type(value).__name__}"
        )
    unknown = sorted(str(name) for name in value if name not in DATA_USE_FIELDS)
    if unknown:
        raise ValidationError(f"policy_context data_use has unknown fields: {', '.join(unknown)}")
    block: dict[str, Any] = {
        "purpose": _code(value.get("purpose"), "purpose"),
        "basis": _code(value.get("basis"), "basis"),
    }
    if "categories" in value:
        categories = value["categories"]
        if not isinstance(categories, (list, tuple)):
            raise ValidationError("policy_context data_use categories must be a list of codes")
        if len(categories) > DATA_USE_MAX_CATEGORIES:
            raise ValidationError(
                f"policy_context data_use names more than {DATA_USE_MAX_CATEGORIES} categories"
            )
        seen: list[str] = []
        for category in categories:
            _code(category, "category")
            if category in seen:
                raise ValidationError(f"policy_context data_use names category {category} twice")
            seen.append(category)
        block["categories"] = seen
    if "reference" in value:
        reference = value["reference"]
        if not isinstance(reference, str) or (
            reference != "" and not _DATA_USE_REFERENCE.fullmatch(reference)
        ):
            raise ValidationError(
                "policy_context data_use reference must be hmac-sha256: and 64 lowercase hex "
                "digits, a keyed digest computed on your machine (hmac_sha256_reference), "
                "never a plain identifier"
            )
        block["reference"] = reference
    return block


def hmac_sha256_reference(key: bytes, id: str) -> str:
    """The keyed reference a data-use declaration may carry, computed on this machine.

    Returns ``hmac-sha256:`` and the lowercase hex HMAC-SHA256 of ``id``'s
    UTF-8 bytes under ``key``. Only the digest is sent: the identifier, such
    as a consent or contract number, never leaves your machine, and without
    your key no one can compute the digest of a guessed identifier. Keep the
    key secret and the same for every reference you want to match later.

    Args:
        key: Your secret, at least 32 bytes.
        id: The identifier, a non-empty string.

    Raises:
        ValidationError: If ``key`` is not bytes of at least 32, or ``id`` is
            not a non-empty string.
    """
    if not isinstance(key, (bytes, bytearray)) or len(key) < HMAC_REFERENCE_MIN_KEY_BYTES:
        raise ValidationError(
            f"key must be bytes, at least {HMAC_REFERENCE_MIN_KEY_BYTES} of them, kept secret"
        )
    if not isinstance(id, str) or id == "":
        raise ValidationError("id must be a non-empty string")
    try:
        message = id.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValidationError("id is not valid Unicode") from exc
    digest = hmac.new(bytes(key), message, hashlib.sha256).hexdigest()
    return HMAC_REFERENCE_PREFIX + digest


# ── the declared client (attested_context.client_name, client_version) ─────
CLIENT_FIELDS = ("client_name", "client_version")
CLIENT_FIELD_MAX_BYTES = 128
_PRINTABLE_ASCII = re.compile(r"[\x20-\x7e]*", re.ASCII)


def check_client_fields(context: Mapping[str, Any]) -> None:
    """Check the declared client name and version in an ``attested_context``.

    They are the AI assistant's own declared name and version, as an MCP
    client gives them: sealed as declared, not verified. Each is at most 128
    bytes of printable ASCII with no leading or trailing space; an empty one
    is left out.

    Raises:
        ValidationError: If either is not such a string.
    """
    for name in CLIENT_FIELDS:
        if name not in context or context[name] is None:
            continue
        value = context[name]
        if (
            not isinstance(value, str)
            or len(value) > CLIENT_FIELD_MAX_BYTES
            or not _PRINTABLE_ASCII.fullmatch(value)
            or value != value.strip(" ")
        ):
            raise ValidationError(
                f"attested_context {name} must be at most {CLIENT_FIELD_MAX_BYTES} bytes of "
                "printable ASCII with no leading or trailing space"
            )


# ── the account stop ───────────────────────────────────────────────────────
ACCOUNT_STOP_PATH = "/account/stop"
ACCOUNT_RESUME_PATH = "/account/resume"
ACCOUNT_STOPPED_CHANGE = "account.stopped"
ACCOUNT_RESUMED_CHANGE = "account.resumed"
ACCOUNT_STOP_FORM = "verdifax.account-stop.v1"
STOP_SIGNOFFS = ("accept", "refuse")
STOP_WEBHOOKS = ("continue", "pause")
STOP_REASON_MAX_BYTES = 1000
DECIDED_BY_OWNER = "owner"
DECIDED_BY_VERDIFAX = "verdifax_admin"


def _positive(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValidationError(f"{name} must be a positive int, got {value!r}")
    return value


def _reason(reason: Any) -> str:
    """The reason as sent, ``""`` for none."""
    if reason is None:
        return ""
    if not isinstance(reason, str):
        raise ValidationError(f"reason must be a string, got {type(reason).__name__}")
    try:
        size = len(reason.encode("utf-8"))
    except UnicodeEncodeError as exc:
        raise ValidationError("reason is not valid Unicode") from exc
    if size > STOP_REASON_MAX_BYTES:
        raise ValidationError(
            f"reason is longer than {STOP_REASON_MAX_BYTES} bytes; only its SHA-256 is sealed"
        )
    return reason


def _reason_sha256(reason: str) -> str:
    return hashlib.sha256(reason.encode("utf-8")).hexdigest() if reason else ""


def stop_scope(signoffs: Any, webhooks: Any) -> tuple[str, str]:
    """Check a stop's scope, with the defaults ``accept`` and ``continue``."""
    signoffs = "accept" if signoffs is None else signoffs
    webhooks = "continue" if webhooks is None else webhooks
    if signoffs not in STOP_SIGNOFFS:
        raise ValidationError(f"signoffs must be accept or refuse, got {signoffs!r}")
    if webhooks not in STOP_WEBHOOKS:
        raise ValidationError(f"webhooks must be continue or pause, got {webhooks!r}")
    return signoffs, webhooks


def account_stop_subject(
    action: str,
    key_id: int,
    signoffs: Optional[str] = None,
    webhooks: Optional[str] = None,
    lifts_sequence: Optional[int] = None,
    reason: Optional[str] = None,
) -> str:
    """The subject the owner key's request key signs for a stop or a resume.

    It is the action, ``key=`` the owner key's id, for a stop ``signoffs=``
    and ``webhooks=`` (defaults ``accept`` and ``continue``), for a resume
    ``lifts=`` the feed place of the stop it lifts, and ``reason_sha256=`` the
    SHA-256 of the reason (empty for none), joined by single spaces. It is
    signed over :func:`owner_change_preimage` with the change
    ``account.stopped`` or ``account.resumed``. Matches the orchestrator's
    ``StopSubject``.

    Raises:
        ValidationError: For an unknown action, a key id that is not
            positive, a stop with a place to lift, a resume with a scope or
            no place, an unknown scope or a reason over 1000 bytes.
    """
    _positive(key_id, "key_id")
    text = _reason(reason)
    parts = [action, f"key={key_id}"]
    if action == "stop":
        if lifts_sequence is not None:
            raise ValidationError("a stop names no lifts_sequence; a resume lifts a stop")
        checked_signoffs, checked_webhooks = stop_scope(signoffs, webhooks)
        parts += [f"signoffs={checked_signoffs}", f"webhooks={checked_webhooks}"]
    elif action == "resume":
        if signoffs is not None or webhooks is not None:
            raise ValidationError("a resume names no scope")
        parts.append(f"lifts={_positive(lifts_sequence, 'lifts_sequence')}")
    else:
        raise ValidationError(f"action must be stop or resume, got {action!r}")
    parts.append("reason_sha256=" + _reason_sha256(text))
    return " ".join(parts)


def owner_key_id(listing: Any) -> int:
    """The id of the account's one active owner key, from ``GET /account/keys``.

    Raises:
        VerdifaxError: If the listing holds no active owner key or more than
            one, so the caller must name ``key_id``.
    """
    keys = listing.get("keys") if isinstance(listing, Mapping) else None
    if not isinstance(keys, list):
        raise VerdifaxError("GET /account/keys returned no keys list")
    owners = [
        k.get("id")
        for k in keys
        if isinstance(k, Mapping) and k.get("owner") is True and k.get("revoked") is not True
    ]
    if len(owners) != 1 or isinstance(owners[0], bool) or not isinstance(owners[0], int):
        raise VerdifaxError(
            "the account does not have exactly one active owner key; pass key_id, the id "
            "of the owner key this client uses"
        )
    return owners[0]


def owner_stop_hold(state: Any) -> int:
    """The feed place of the owner's standing stop, from ``GET /account/stop``.

    Raises:
        VerdifaxError: If no owner stop stands.
    """
    holds = state.get("holds") if isinstance(state, Mapping) else None
    for hold in holds if isinstance(holds, list) else []:
        if isinstance(hold, Mapping) and hold.get("holder") == "owner":
            place = hold.get("stop_sequence")
            if isinstance(place, int) and not isinstance(place, bool) and place > 0:
                return place
    raise VerdifaxError(
        "no owner stop stands on this account (GET /account/stop); a stop Verdifax placed "
        "is lifted only by Verdifax"
    )


def stop_body(
    signoffs: str,
    webhooks: str,
    reason: str,
    signature: Optional[Mapping[str, str]] = None,
) -> dict[str, Any]:
    """The body of a stop: the scope, the reason when given, the owner's signature when signed."""
    body: dict[str, Any] = {"signoffs": signoffs, "webhooks": webhooks}
    if reason:
        body["reason"] = reason
    if signature is not None:
        body["owner_signature"] = dict(signature)
    return body


def owner_stop_signature(
    key: "Ed25519PrivateKey", account: str, change: str, subject: str
) -> dict[str, str]:
    """The owner's signature over a stop or resume subject."""
    return owner_change_signature(key, account, change, subject)


def _public_key(key: "Ed25519PrivateKey") -> str:
    return base64.b64encode(key.public_key().public_bytes_raw()).decode("ascii")


def stop_answer(
    answer: Any,
    *,
    action: str,
    decided_by: str,
    reason: str,
    scope: Optional[tuple[str, str]] = None,
    key_id: Optional[int] = None,
    lifts_sequence: Optional[int] = None,
    sent_signature: Optional[Mapping[str, str]] = None,
    key: "Optional[Ed25519PrivateKey]" = None,
    unsigned: bool = False,
) -> dict[str, Any]:
    """Check the sealed ``account_stop`` record in a stop or resume answer against what was sent.

    Raises:
        VerdifaxError: If the answer has no record or the record differs
            from what was sent: its form, action, who decided, scope, reason
            hash, key, place lifted, or the owner's signature (its time,
            nonce and public key), or an unsigned stop carries a signature or
            no unsigned statement.
    """
    record = answer.get("account_stop") if isinstance(answer, Mapping) else None
    if not isinstance(record, Mapping):
        raise VerdifaxError("the server's answer has no account_stop record")

    def differs(name: str) -> VerdifaxError:
        return VerdifaxError(f"the server's account stop record has another {name} than was sent")

    if record.get("format") != ACCOUNT_STOP_FORM:
        raise differs("format")
    if record.get("action") != action:
        raise differs("action")
    if record.get("decided_by") != decided_by:
        raise differs("decided_by")
    if (record.get("reason_sha256") or "") != _reason_sha256(reason):
        raise differs("reason_sha256")
    if scope is not None:
        sealed_scope = record.get("scope")
        if (
            not isinstance(sealed_scope, Mapping)
            or (
                sealed_scope.get("signoffs"),
                sealed_scope.get("webhooks"),
            )
            != scope
        ):
            raise differs("scope")
    if key_id is not None and record.get("key_id") != key_id:
        raise differs("key_id")
    if lifts_sequence is not None and record.get("lifts_sequence") != lifts_sequence:
        raise differs("lifts_sequence")
    sealed = record.get("owner_signature")
    if sent_signature is not None and key is not None:
        if not isinstance(sealed, Mapping):
            raise VerdifaxError("the server's account stop record carries no owner_signature")
        for name in ("signature", "signed_at", "nonce"):
            if sealed.get(name) != sent_signature[name]:
                raise differs(f"owner_signature {name}")
        if sealed.get("public_key") != _public_key(key):
            raise VerdifaxError(
                "the server's account stop record names another owner_signature public_key "
                "than this client's signing_key"
            )
    elif sealed is not None:
        raise VerdifaxError("the server's account stop record carries a signature none was sent")
    if unsigned and not (isinstance(record.get("unsigned"), str) and record.get("unsigned")):
        raise VerdifaxError("the server's unsigned stop record carries no unsigned statement")
    result: dict[str, Any] = dict(answer)
    return result


def admin_stop_path(account_id: int, action: str) -> str:
    """``/admin/accounts/{account_id}/stop`` or ``/resume`` for a checked account number."""
    _positive(account_id, "account_id")
    return f"/admin/accounts/{account_id}/{action}"


def resume_body(
    lifts_sequence: Optional[int], reason: str, signature: Optional[Mapping[str, str]] = None
) -> dict[str, Any]:
    """The body of a resume: the place lifted when given, the reason, the owner's signature."""
    body: dict[str, Any] = {}
    if lifts_sequence is not None:
        body["lifts_sequence"] = lifts_sequence
    if reason:
        body["reason"] = reason
    if signature is not None:
        body["owner_signature"] = dict(signature)
    return body


# ── sign-offs refused during a stop ────────────────────────────────────────
SIGNOFF_REFUSAL_FORM = "verdifax.signoff-refusal.v1"
STOP_REASON_CODE = "ACCOUNT_STOPPED"


def raise_signoff_refusal(exc: APIError, sent: Mapping[str, Any]) -> None:
    """Raise :class:`SignOffRefusedError` for a sign-off refused during a stop.

    The server answers 409 with ``error_code`` ``ACCOUNT_STOPPED`` and the
    sealed refusal record when a stop whose scope refuses sign-offs stands.
    Any other error is left to the caller to raise as before.

    Raises:
        SignOffRefusedError: With the sealed refusal, when it is one.
        VerdifaxError: If the refusal names another sign-off than was sent.
    """
    body = exc.response_body or {}
    refusal = body.get("signoff_refusal")
    if exc.status_code != 409 or body.get("error_code") != STOP_REASON_CODE:
        return
    if not isinstance(refusal, Mapping):
        return
    if refusal.get("format") != SIGNOFF_REFUSAL_FORM:
        raise VerdifaxError("the server's sign-off refusal has an unknown format")
    for name in ("signature", "nonce"):
        if refusal.get(name) != sent.get(name):
            raise VerdifaxError(f"the server's sign-off refusal has another {name} than was sent")
    raise SignOffRefusedError(
        message=exc.message,
        status_code=exc.status_code,
        response_body=exc.response_body,
        signoff_refusal=dict(refusal),
    ) from exc


# ── a member key's tool allowlist ──────────────────────────────────────────
AGENT_TOOLS = (
    "verify_record",
    "verify_feed",
    "get_record",
    "list_records",
    "read_feed",
    "list_pending_signoffs",
    "get_signoffs",
    "test_policy",
    "seal_decision",
    "prepare_signoff",
)
STOP_PERMISSION = "account_stop"
NEVER_GRANTED = (
    "account_resume",
    "resume",
    "owner",
    "manage_keys",
    "manage_policy",
    "approver",
    "sign_off",
    "signoff",
)
ALLOWED_TOOLS_HEADER = "X-Verdifax-Allowed-Tools"


def allowed_tools_list(tools: Any) -> list[str]:
    """Check a member key's tool allowlist and return it as given.

    One or more distinct names, each a verdifax-mcp tool or
    ``account_stop``, which lets the key place the owner's stop and never
    lift one. Owner powers and approver keys are never granted.

    Raises:
        ValidationError: If ``tools`` is empty, not a list of strings, names
            one twice, or names anything else.
    """
    if isinstance(tools, (str, bytes)) or not isinstance(tools, Sequence) or len(tools) == 0:
        raise ValidationError("allowed_tools must be a non-empty list of tool names")
    seen: list[str] = []
    for tool in tools:
        if tool in NEVER_GRANTED:
            raise ValidationError(
                f"allowed_tools: {tool!r} can never be granted: owner powers and approver keys "
                "stay with the owner and the approvers"
            )
        if not isinstance(tool, str) or (tool not in AGENT_TOOLS and tool != STOP_PERMISSION):
            raise ValidationError(
                f"allowed_tools: {tool!r} is not a tool; the tools are "
                f"{', '.join(AGENT_TOOLS)}, and the stop permission is {STOP_PERMISSION}"
            )
        if tool in seen:
            raise ValidationError(f"allowed_tools names {tool} twice")
        seen.append(tool)
    return seen


def allowed_tools_answer(answer: Any, sent: Sequence[str]) -> dict[str, Any]:
    """Check that a created key's answer carries the allowlist sent, sorted.

    Raises:
        VerdifaxError: If it does not.
    """
    if not isinstance(answer, Mapping) or answer.get("allowed_tools") != sorted(sent):
        raise VerdifaxError("the server's key has another allowed_tools than was sent")
    result: dict[str, Any] = dict(answer)
    return result


def allowed_tools_from_header(value: Optional[str]) -> Optional[list[str]]:
    """The allowlist ``GET /stats`` reports, or ``None`` when the key has none."""
    if value is None:
        return None
    return [name.strip() for name in value.split(",") if name.strip()]


# ── the round 64 feed records, as the server sends them ───────────────────


class SetupDeclaredByCaller(TypedDict, total=False):
    """What the request declared about its AI setup."""

    model_provider: str
    model_name: str
    model_version: str
    model_temperature: str
    prompt_hash: str
    client_name: str
    client_version: str


class SetupAttestedByVerdifax(TypedDict, total=False):
    """What Verdifax's AI review stated about itself."""

    review_model: str
    review_prompt_id: str
    review_checker_id: str


class SetupFacts(TypedDict, total=False):
    """A setup's watched values, each under who stated it."""

    declared_by_caller: SetupDeclaredByCaller
    attested_by_verdifax: SetupAttestedByVerdifax


class SetupChangeRecord(TypedDict):
    """``verdifax.setup-change.v1``, the entry of a ``setup.changed`` event.

    The run's setup fingerprint (``setup_hash``) differs from the last one
    the policy's setup watch saw in its ``scope``. It states what the
    request declared and what Verdifax's AI review stated; it never says
    which model ran. A plain ``dict`` at run time, kept as the server sent it.
    """

    format: str
    run_id: int
    record_kind: str
    record_hash: str
    scope: str
    activation_hash: str
    fields: list[str]
    previous_setup_hash: str
    setup_hash: str
    setup: SetupFacts
    changed_at: str
    signal: dict[str, Any]
    setup_change_hash: str
    anchor: NotRequired[dict[str, Any]]


class PolicyReviewDueRecord(TypedDict):
    """``verdifax.policy-review-due.v1``, the entry of a ``review.due`` event.

    The review date an activation's policy declares (``review_by`` or
    ``interval_days``) passed while it was still in force; sealed once per
    activation. It states a date passed, nothing about the policy itself.
    """

    format: str
    chain_id: str
    activation_sequence: int
    activation_hash: str
    document_hash: str
    activated_at: str
    review_by: NotRequired[str]
    interval_days: NotRequired[int]
    due_at: str
    statement: str
    stated_at: str
    signal: dict[str, Any]
    review_due_hash: str
    anchor: NotRequired[dict[str, Any]]


class AccountStopRecord(TypedDict):
    """``verdifax.account-stop.v1``, the entry of ``account.stopped`` or ``account.resumed``.

    Who placed or lifted a stop (``owner`` or ``verdifax_admin``), its scope,
    the runs already in progress, and for a resume the place it lifts. An
    owner's stop sent without a signature carries ``unsigned``, the
    server's word.
    """

    format: str
    action: str
    decided_by: str
    key_id: NotRequired[int]
    scope: NotRequired[dict[str, str]]
    reason_sha256: NotRequired[str]
    runs_in_progress: int
    lifts_sequence: NotRequired[int]
    owner_signature: NotRequired[dict[str, str]]
    unsigned: NotRequired[str]
    changed_at: str
    signal: dict[str, Any]
    account_stop_hash: str
    anchor: NotRequired[dict[str, Any]]


class SignOffRefusalRecord(TypedDict):
    """``verdifax.signoff-refusal.v1``, the entry of a ``signoff.refused`` event.

    A sign-off an active approver signed, refused because a stop whose
    scope refuses sign-offs stood, kept exactly as signed. It is not a
    sign-off: it never counts as an approval.
    """

    format: str
    chain_id: str
    previous_signoff_hash: str
    target: dict[str, Any]
    decision: str
    note_hash: NotRequired[str]
    approver_key: str
    approver_id: int
    signature: str
    signed_at: str
    nonce: str
    stop_sequence: int
    reason_code: str
    refused_at: str
    signal: dict[str, Any]
    signoff_refusal_hash: str
    anchor: NotRequired[dict[str, Any]]
