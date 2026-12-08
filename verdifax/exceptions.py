"""Exception hierarchy for the Verdifax SDK.

All errors raised by the SDK derive from :class:`VerdifaxError`. Callers
that want a single ``except`` clause covering everything the SDK might
raise can catch ``VerdifaxError``; callers that care about specific
failure modes can catch the more specific subclasses below.
"""

from __future__ import annotations

from typing import Any, Mapping, Optional


class VerdifaxError(Exception):
    """Base class for every exception raised by the Verdifax SDK.

    Attributes:
        last_sequence: Set on an error ``follow_signals`` raises: the last
            sequence of the feed it read. Pass it as ``after`` to go on from
            the same place. ``None`` on every other error.
        head: Set on an error ``follow_signals`` raises: the newest feed
            head it kept, ``None`` when it kept none. ``None`` on every
            other error.
        after_event_hash: Set on an error ``follow_signals`` raises: the
            ``event_hash`` of event ``last_sequence``, the last event
            finished, or the ``after_event_hash`` given when none was
            finished (``None`` when neither). Pass it back with
            ``last_sequence`` to resume. ``None`` on every other error.
    """

    last_sequence: Optional[int] = None
    head: Optional[Mapping[str, Any]] = None
    after_event_hash: Optional[str] = None


class ValidationError(VerdifaxError):
    """Raised when a request payload fails client-side validation.

    This is raised before any HTTP call is made, for example when a
    ``program_id`` is not a 64-character lowercase hex string.
    """


class ValidationValueError(ValidationError, ValueError):
    """A :class:`ValidationError` that is also a :class:`ValueError`.

    Raised where a function documents ``ValueError`` for bad input, such as
    the :mod:`verdifax.section0` hash helpers given a missing field, so a
    caller can catch it as either type.
    """


class ConnectionError(VerdifaxError):
    """Raised when the SDK cannot reach the Verdifax API.

    This wraps transport-level failures (DNS, TCP, TLS, timeouts) so
    callers do not need to import ``httpx`` to catch them.
    """


class UnsupportedOperationError(VerdifaxError):
    """Raised when a caller invokes an SDK method that can no longer give a true answer.

    ``verify()`` raises this as of 0.6.0: it re-ran the pipeline and
    compared manifest hashes, a comparison that cannot succeed against
    the production orchestrator. The message names the replacement.
    """


# The sealed receipts a refused or halted run's 422 carries, one per body.
# A failed run's 422 carries none of them.
_SEALED_RECEIPT_KEYS = (
    "deny_receipt",
    "ccv_halt_receipt",
    "macc_halt_receipt",
    "aivp_t4_halt_receipt",
    "attestation_gap_receipt",
)


class APIError(VerdifaxError):
    """Raised when the Verdifax API returns a non-success HTTP response.

    Attributes:
        status_code: HTTP status returned by the API.
        message: Human-readable error message from the response body, if any.
        response_body: The decoded JSON response body, when available.
        signed_request: The exact signed text, when the refused call was signed.
    """

    def __init__(
        self,
        message: str,
        status_code: int,
        response_body: Optional[dict[str, Any]] = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.message = message
        self.response_body = response_body
        self.signed_request: Optional[str] = None

    @property
    def record_hash(self) -> Optional[str]:
        """The sealed record of a refused or halted run, from the error body."""
        value = (self.response_body or {}).get("record_hash")
        return value if isinstance(value, str) and value else None

    @property
    def sealed_receipt(self) -> Optional[str]:
        """The name of the sealed receipt in the error body, such as
        ``"deny_receipt"`` or ``"aivp_t4_halt_receipt"``, when it holds exactly
        one; ``None`` for a failed run, whose answer carries no deny, halt or
        attestation-gap receipt."""
        body = self.response_body if isinstance(self.response_body, dict) else {}
        found = [key for key in _SEALED_RECEIPT_KEYS if isinstance(body.get(key), dict)]
        return found[0] if len(found) == 1 else None

    @property
    def aivp_trace_text(self) -> Optional[str]:
        """The text the AI review checked, on a run its review halted: returned
        once, and the halt receipt seals its hash."""
        value = (self.response_body or {}).get("aivp_trace_text")
        return value if isinstance(value, str) and value else None

    def __repr__(self) -> str:  # pragma: no cover - cosmetic
        return f"APIError(status_code={self.status_code!r}, message={self.message!r})"


class AuthError(APIError):
    """Raised on HTTP 401: the API key is missing, unknown or revoked.

    A subclass of :class:`APIError`, so ``except APIError`` still catches it.
    """

    def __repr__(self) -> str:  # pragma: no cover - cosmetic
        return f"AuthError(status_code={self.status_code!r}, message={self.message!r})"


class NotFoundError(APIError):
    """Raised on HTTP 404: the route or the thing it names does not exist.

    A subclass of :class:`APIError`, so ``except APIError`` still catches it.
    """

    def __repr__(self) -> str:  # pragma: no cover - cosmetic
        return f"NotFoundError(status_code={self.status_code!r}, message={self.message!r})"


class WebhookVerificationError(VerdifaxError):
    """Raised when a webhook delivery fails a check, so it must not be trusted.

    Attributes:
        check: Which check failed: ``secret``, ``webhook-id``,
            ``webhook-timestamp``, ``webhook-signature`` or ``body``.
    """

    def __init__(self, check: str, message: str) -> None:
        super().__init__(f"{check}: {message}")
        self.check = check


class SignOffRefusedError(APIError):
    """Raised when a sign-off was refused because the account is stopped.

    While a stop whose scope refuses sign-offs stands, the server refuses a
    valid signed sign-off with HTTP 409 and ``error_code`` ``ACCOUNT_STOPPED``,
    and seals the refusal in the account's feed as a ``signoff.refused``
    event. The refusal is not a sign-off: it never counts as an approval.

    Attributes:
        signoff_refusal: The sealed ``verdifax.signoff-refusal.v1`` record,
            checked to name the sign-off that was sent.
    """

    def __init__(
        self,
        message: str,
        status_code: int,
        response_body: Optional[dict[str, Any]] = None,
        signoff_refusal: Optional[dict[str, Any]] = None,
    ) -> None:
        super().__init__(message=message, status_code=status_code, response_body=response_body)
        self.signoff_refusal: dict[str, Any] = dict(signoff_refusal or {})

    def __repr__(self) -> str:  # pragma: no cover - cosmetic
        return f"SignOffRefusedError(status_code={self.status_code!r}, message={self.message!r})"


class StageError(APIError):
    """Raised when a specific pipeline stage rejects a run.

    The Verdifax orchestrator returns ``error_stage`` in its response when
    one of the nine pipeline stages fails. The SDK surfaces that stage name
    on this exception so callers can branch on which stage rejected the
    request (DOG, DTL, DKEC, AER, ZKSP, PHASE4, LEDGER, REGISTRY, DLA).
    """

    def __init__(
        self,
        message: str,
        status_code: int,
        stage: str,
        response_body: Optional[dict[str, Any]] = None,
    ) -> None:
        super().__init__(message=message, status_code=status_code, response_body=response_body)
        self.stage = stage

    def __repr__(self) -> str:  # pragma: no cover - cosmetic
        return f"StageError(stage={self.stage!r}, status_code={self.status_code!r}, message={self.message!r})"


__all__ = [
    "APIError",
    "AuthError",
    "NotFoundError",
    "ConnectionError",
    "SignOffRefusedError",
    "StageError",
    "UnsupportedOperationError",
    "ValidationError",
    "ValidationValueError",
    "VerdifaxError",
    "WebhookVerificationError",
]
