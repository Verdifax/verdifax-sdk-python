"""Shared response handling for sync and async clients.

Centralizing this logic keeps :class:`VerdifaxClient` and
:class:`AsyncVerdifaxClient` from duplicating error-translation code.
"""

from __future__ import annotations

from typing import Any, Mapping, NoReturn, Optional

import httpx

from .exceptions import (
    APIError,
    AuthError,
    NotFoundError,
    ConnectionError as VerdifaxConnectionError,
    StageError,
    VerdifaxError,
)


def parse_response(response: httpx.Response) -> dict[str, Any]:
    """Validate an HTTP response and return its decoded JSON body.

    Raises :class:`StageError` for orchestrator stage failures (HTTP 422
    with an ``error_stage`` in the body), :class:`APIError` for any other
    non-2xx response, and returns the JSON body on success. A success
    whose body is not JSON, such as a sign-in page from a proxy, or an
    empty success body, raises :class:`VerdifaxError` saying the answer
    could not be read. An error whose body is not JSON carries
    ``response_body`` ``None``.
    """
    try:
        body: Any = response.json()
    except ValueError:
        if response.is_success:
            request = response.request
            if not response.content.strip():
                raise VerdifaxError(
                    f"verdifax: the answer to {request.method} {request.url.path} could not be "
                    f"read: HTTP {response.status_code} with an empty body"
                ) from None
            raise VerdifaxError(
                f"verdifax: the answer to {request.method} {request.url.path} could not be "
                f"read: HTTP {response.status_code} with a body that is not JSON "
                f"(Content-Type {response.headers.get('Content-Type') or 'not given'})"
            ) from None
        body = None

    if response.is_success:
        result: dict[str, Any] = body
        return result
    _raise_for_error(response, body)


def _raise_for_error(response: httpx.Response, body: Any) -> NoReturn:
    """Raise the typed error for a non-2xx ``response`` with decoded ``body``."""
    message = _extract_message(body) or response.reason_phrase or "request failed"
    stage = body.get("error_stage") if isinstance(body, dict) else None
    if response.status_code == 422 and stage:
        raise StageError(
            message=message,
            status_code=response.status_code,
            stage=str(stage),
            response_body=body if isinstance(body, dict) else None,
        )
    error_type = {401: AuthError, 404: NotFoundError}.get(response.status_code, APIError)
    raise error_type(
        message=message,
        status_code=response.status_code,
        response_body=body if isinstance(body, dict) else None,
    )


def parse_signed_response(
    response: httpx.Response, request_body: Mapping[str, Any]
) -> dict[str, Any]:
    """Same as :func:`parse_response`, and an error keeps the signed text.

    A refused or halted run is often the one an auditor most wants to check,
    so its error carries what a success would.
    """
    try:
        return parse_response(response)
    except APIError as exc:
        exc.signed_request = request_body.get("signed_request")
        raise


def checked_response(response: httpx.Response) -> httpx.Response:
    """Return ``response`` for reading a non-JSON or byte-exact body.

    A non-2xx response raises the same errors as :func:`parse_response`;
    a success is returned whatever its body.
    """
    if response.is_success:
        return response
    try:
        body: Any = response.json()
    except ValueError:
        body = None
    _raise_for_error(response, body)


def _extract_message(body: Any) -> Optional[str]:
    if isinstance(body, dict):
        for key in ("error", "message", "detail"):
            value = body.get(key)
            if isinstance(value, str) and value:
                return value
    return None


def wrap_transport_error(exc: httpx.HTTPError) -> VerdifaxConnectionError:
    """Translate an httpx transport error into a Verdifax ``ConnectionError``."""
    return VerdifaxConnectionError(f"verdifax: failed to reach API: {exc}")


__all__ = ["checked_response", "parse_response", "parse_signed_response", "wrap_transport_error"]
