"""Retries for idempotent requests, shared by the sync and async clients.

GET, HEAD and OPTIONS are retried after a transport failure or an HTTP
429, 502, 503 or 504, with exponential backoff and full jitter, the same
attempts and backoff as the Node and Go SDKs. POST, PUT and DELETE are
never retried: replaying one could run it twice, and a retried signed
request would be refused as a replay.

An answer to retry that carries ``Retry-After`` in whole seconds is
honored: the next attempt waits at least that long. When it asks for more
than :data:`MAX_RETRY_AFTER` seconds (a daily quota, for example), the SDK
does not retry and the caller gets that answer's error at once.
"""

from __future__ import annotations

import asyncio
import math
import random
import time
from typing import Any, Optional

import httpx

from .exceptions import ValidationError

DEFAULT_MAX_RETRIES = 3
DEFAULT_RETRY_BASE_DELAY = 0.2
MAX_RETRY_AFTER = 60
"""The longest ``Retry-After``, in seconds, the SDK waits before retrying."""

_RETRYABLE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_RETRYABLE_STATUSES = frozenset({429, 502, 503, 504})


def check_client_settings(timeout: Any, retry_base_delay: Any) -> None:
    """Refuse a negative or NaN timeout or retry base delay when a client is built.

    Raises:
        ValidationError: Naming the setting. ``None`` (no timeout) and an
            ``httpx.Timeout`` pass as given.
    """
    for name, value in (("timeout", timeout), ("retry_base_delay", retry_base_delay)):
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            if math.isnan(value) or value < 0:
                raise ValidationError(f"{name} must be zero or more seconds, got {value!r}")


def check_max_retries(max_retries: Any) -> int:
    """Refuse a ``max_retries`` that is not a whole number when a client is built.

    A whole-valued float such as ``2.0`` is taken as that number.

    Raises:
        ValidationError: If it is not a whole number.
    """
    if isinstance(max_retries, int):
        return max_retries
    if isinstance(max_retries, float) and math.isfinite(max_retries) and max_retries.is_integer():
        return int(max_retries)
    raise ValidationError(f"max_retries must be a whole number, got {max_retries!r}")


def effective_timeout(timeout: Any, default: float) -> Any:
    """A timeout of 0 means the default, as in the Go SDK; any other value is kept."""
    if isinstance(timeout, (int, float)) and not isinstance(timeout, bool) and timeout == 0:
        return default
    return timeout


def attempts_for(request: httpx.Request, max_retries: int) -> int:
    """How many times ``request`` may be sent."""
    if request.method.upper() in _RETRYABLE_METHODS:
        return max(0, max_retries) + 1
    return 1


def backoff_delay(base_delay: float, attempt: int) -> float:
    """Seconds to wait before retry ``attempt``: rand(0, base * 2^(attempt - 1))."""
    return random.uniform(0, base_delay * 2 ** (attempt - 1))


def retry_after_seconds(response: httpx.Response) -> Optional[int]:
    """The answer's ``Retry-After`` in whole seconds, or None when it has none."""
    value = response.headers.get("Retry-After", "").strip()
    if not value or not value.isascii() or not value.isdigit():
        return None
    return int(value)


def retry_wait(
    response: Optional[httpx.Response], base_delay: float, attempt: int
) -> Optional[float]:
    """Seconds to wait before retry ``attempt``, or None to stop retrying.

    A ``Retry-After`` above :data:`MAX_RETRY_AFTER` stops the retries; a
    shorter one is the least the SDK waits.
    """
    delay = backoff_delay(base_delay, attempt)
    if response is None:
        return delay
    asked = retry_after_seconds(response)
    if asked is None:
        return delay
    if asked > MAX_RETRY_AFTER:
        return None
    return max(delay, float(asked))


class RetryingClient(httpx.Client):
    """``httpx.Client`` that retries idempotent requests."""

    def __init__(self, *, max_retries: int, retry_base_delay: float, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._max_retries = max_retries
        self._retry_base_delay = retry_base_delay

    def send(self, request: httpx.Request, **kwargs: Any) -> httpx.Response:
        attempts = attempts_for(request, self._max_retries)
        attempt = 0
        while True:
            answer: Optional[httpx.Response] = None
            try:
                response = super().send(request, **kwargs)
            except httpx.TransportError:
                if attempt + 1 >= attempts:
                    raise
            else:
                if response.status_code not in _RETRYABLE_STATUSES or attempt + 1 >= attempts:
                    return response
                answer = response
            attempt += 1
            wait = retry_wait(answer, self._retry_base_delay, attempt)
            if wait is None and answer is not None:
                return answer
            if answer is not None:
                answer.close()
            time.sleep(wait or 0.0)


class AsyncRetryingClient(httpx.AsyncClient):
    """``httpx.AsyncClient`` that retries idempotent requests."""

    def __init__(self, *, max_retries: int, retry_base_delay: float, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._max_retries = max_retries
        self._retry_base_delay = retry_base_delay

    async def send(self, request: httpx.Request, **kwargs: Any) -> httpx.Response:
        attempts = attempts_for(request, self._max_retries)
        attempt = 0
        while True:
            answer: Optional[httpx.Response] = None
            try:
                response = await super().send(request, **kwargs)
            except httpx.TransportError:
                if attempt + 1 >= attempts:
                    raise
            else:
                if response.status_code not in _RETRYABLE_STATUSES or attempt + 1 >= attempts:
                    return response
                answer = response
            attempt += 1
            wait = retry_wait(answer, self._retry_base_delay, attempt)
            if wait is None and answer is not None:
                return answer
            if answer is not None:
                await answer.aclose()
            await asyncio.sleep(wait or 0.0)


__all__ = [
    "AsyncRetryingClient",
    "DEFAULT_MAX_RETRIES",
    "DEFAULT_RETRY_BASE_DELAY",
    "MAX_RETRY_AFTER",
    "RetryingClient",
    "attempts_for",
    "check_client_settings",
    "backoff_delay",
    "retry_after_seconds",
    "retry_wait",
]
