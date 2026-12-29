"""Asynchronous Verdifax API client.

Mirrors :class:`verdifax.VerdifaxClient` but uses ``httpx.AsyncClient``.

Example:
    >>> import asyncio
    >>> from verdifax import AsyncVerdifaxClient
    >>>
    >>> async def main():
    ...     async with AsyncVerdifaxClient() as client:
    ...         receipt = await client.attest(
    ...             payload="hello verdifax",
    ...             program_id="a" * 64,
    ...             route_id="route-test",
    ...             registry_record_hash="b" * 64,
    ...         )
    ...         return receipt.manifest_hash
"""

from __future__ import annotations

import os
from types import TracebackType
from typing import Any, Callable, Mapping, NoReturn, Optional, Sequence, Type, Union

import httpx

from ._requests import (
    ACCOUNT_PATH,
    ACCOUNT_POLICIES_PATH,
    ACCOUNT_TIME_ZONE_PATH,
    POLICIES_PATH,
    BatchRow,
    account_key_body,
    account_key_path,
    account_label,
    account_setting_answer,
    ACCOUNT_PROGRAMS_PATH,
    ACCOUNT_PROGRAMS_REVOKE_PATH,
    check_program_record,
    program_registration_answer,
    program_registration_body,
    program_revocation_answer,
    program_revocation_body,
    account_setting_body,
    account_setting_change,
    account_setting_path,
    account_time_zone_body,
    activation_record,
    admin_account_body,
    admin_accounts,
    admin_erase_body,
    admin_key_body,
    admin_owner_key_replacement_path,
    admin_run_deletion_answer,
    admin_run_deletion_path,
    attest_receipt,
    answer_object,
    batch_body,
    batch_response,
    check_account_label,
    check_run_deletion,
    parse_export_csv,
    policy_activation_body,
    policy_history,
    policy_path,
    policy_test_body,
    policy_upload_body,
    provider_attest_args,
    public_report_path,
    query_params,
    refuse_unsigned_account_change,
    refuse_unsigned_owner_change,
    report_request,
    run_deletion_answer,
    run_deletion_body,
    run_deletion_path,
    run_path,
    token_segment,
)
from ._retry import (
    AsyncRetryingClient,
    DEFAULT_MAX_RETRIES,
    DEFAULT_RETRY_BASE_DELAY,
    check_client_settings,
    check_max_retries,
    effective_timeout,
)
from ._signals import (
    FEED_KEYS_PATH,
    FOLLOW_WAIT_DEFAULT,
    WEBHOOKS_PATH,
    WEBHOOK_DELETED,
    WEBHOOK_SUBSCRIBED,
    AsyncSignalFollower,
    FeedHead,
    SignalsRequest,
    deliveries_request,
    failure_receipt_path,
    feed_key_body,
    feed_key_path,
    find_webhook,
    follow_request,
    signal_page,
    signals_path,
    signals_request,
    signed_webhook_body,
    webhook_body,
    webhook_change_answer,
    webhook_end_body,
    webhook_path,
    webhook_value,
)
from ._signoffs import (
    APPROVERS_PATH,
    SIGNOFF_HISTORY_PATH,
    SignOffTargetLike,
    ApproverKeyLike,
    approver_body,
    approver_path,
    newest_signoff_path,
    prepare_signoff,
    run_signoffs_path,
    signoff_body,
    signoff_list,
    signoff_record,
    submit_signoff_path,
    publication_path,
)
from ._summaries import (
    RESPONSE_TIMES_PATH,
    SUMMARIES_PATH,
    PeriodSummary,
    ResponseTimesReport,
    SummaryAnswer,
    pdf_bytes,
    response_times_query,
    response_times_report,
    summary_answer,
    summary_body,
    summary_document,
    summary_head_document,
    summary_limit,
    summary_list,
    summary_path,
)
from ._round64 import (
    check_client_fields,
    ACCOUNT_RESUME_PATH,
    ACCOUNT_RESUMED_CHANGE,
    ACCOUNT_STOP_PATH,
    ACCOUNT_STOPPED_CHANGE,
    ALLOWED_TOOLS_HEADER,
    DECIDED_BY_OWNER,
    DECIDED_BY_VERDIFAX,
    _reason,
    account_stop_subject,
    admin_stop_path,
    allowed_tools_answer,
    allowed_tools_from_header,
    allowed_tools_list,
    owner_key_id,
    owner_stop_hold,
    owner_stop_signature,
    raise_signoff_refusal,
    resume_body,
    stop_answer,
    stop_body,
    stop_scope,
)
from ._signing import (
    ACCOUNT_REQUEST_KEY_PATH,
    REQUEST_KEY_PATH,
    attach_signature,
    load_signing_key,
    request_key_body,
    request_key_clear_body,
    request_key_rotation_body,
)
from ._transport import checked_response, parse_response, wrap_transport_error
from ._validation import (
    validate_hex64,
    validate_positive_id,
    validate_run_id,
)
from ._version import __version__
from .client import (
    DEFAULT_BASE_URL,
    DEFAULT_TIMEOUT,
    ENV_API_KEY,
    VERIFY_UNSUPPORTED_MESSAGE,
    VerdifaxClient,
    env_base_url,
)
from .exceptions import APIError, UnsupportedOperationError, ValidationError
from .jobs import AsyncJob
from .models import (
    AccountRunsExport,
    AttestationReceipt,
    AttestedContext,
    ExecuteBatchResponse,
    ExecutionManifest,
    Run,
    RunList,
    RunsExport,
    RunsExportCSV,
    VerifyResponse,
)
from .research import (
    DeterminismResult,
    ReproducibilityContext,
    determinism_body,
    determinism_result,
)


class AsyncVerdifaxClient:
    """Async client for the Verdifax pipeline REST API.

    Args:
        base_url: Base URL of the Verdifax API. Falls back to
            ``$VERDIFAX_BASE_URL``, then ``$VERDIFAX_API_URL``, and finally
            to the production API at ``https://api.verdifax.com``.
        api_key: Optional API key sent as the ``X-Verdifax-Key`` header.
            Falls back to ``$VERDIFAX_API_KEY`` when None; an explicit ``""``
            sends no key.
        timeout: Request timeout in seconds. Defaults to 90, and 0 also means
            90, as in the Go SDK. A negative or NaN timeout, or
            retry_base_delay, or a max_retries that is not a whole number,
            raises ValidationError here.
        transport: Optional custom ``httpx.AsyncBaseTransport`` for tests.
        signing_key: Optional 32 raw bytes of an Ed25519 private key. When
            set, every call to ``POST /execute`` is sent as signed text with
            a request signature, each row of a batch carries its own, and a
            determinism check carries one. ``activate_policy`` and
            ``activate_account_policy`` send the key's approval of the
            change. Needs
            ``pip install "verdifax[signing]"``. The key is never sent to the
            server.
    """

    def __init__(
        self,
        base_url: Optional[str] = None,
        api_key: Optional[str] = None,
        timeout: float = DEFAULT_TIMEOUT,
        transport: Optional[httpx.AsyncBaseTransport] = None,
        signing_key: Optional[bytes] = None,
        user_agent: Optional[str] = None,
        max_retries: int = DEFAULT_MAX_RETRIES,
        retry_base_delay: float = DEFAULT_RETRY_BASE_DELAY,
    ) -> None:
        check_client_settings(timeout, retry_base_delay)
        max_retries = check_max_retries(max_retries)
        timeout = effective_timeout(timeout, DEFAULT_TIMEOUT)
        self._signing_key = None if signing_key is None else load_signing_key(signing_key)
        self.base_url = (base_url or env_base_url() or DEFAULT_BASE_URL).rstrip("/")
        # An explicit key, even "", beats the environment; only None reads it.
        self.api_key = api_key if api_key is not None else os.environ.get(ENV_API_KEY)
        self.timeout = timeout

        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": user_agent or f"verdifax-python/{__version__} (async)",
        }
        if self.api_key:
            headers["X-Verdifax-Key"] = self.api_key

        self._http = AsyncRetryingClient(
            max_retries=max_retries,
            retry_base_delay=retry_base_delay,
            base_url=self.base_url,
            timeout=timeout,
            headers=headers,
            transport=transport,
        )

    # ── lifecycle ──────────────────────────────────────────────────────────
    async def close(self) -> None:
        """Release the underlying HTTP connection pool."""
        await self._http.aclose()

    async def __aenter__(self) -> "AsyncVerdifaxClient":
        return self

    async def __aexit__(
        self,
        exc_type: Optional[Type[BaseException]],
        exc_val: Optional[BaseException],
        exc_tb: Optional[TracebackType],
    ) -> None:
        await self.close()

    # ── public API ─────────────────────────────────────────────────────────
    async def health(self) -> dict[str, Any]:
        """Liveness check. Returns the JSON body of ``GET /health``."""
        try:
            response = await self._http.get("/health")
        except httpx.HTTPError as exc:
            raise wrap_transport_error(exc) from exc
        return parse_response(response)

    async def attest(
        self,
        payload: Union[str, bytes],
        program_id: str,
        route_id: str,
        registry_record_hash: str,
        attested_context: Optional[AttestedContext] = None,
        reproducibility_context: Optional[Any] = None,
        ai_output_text: Optional[str] = None,
        request_substance: Optional[dict[str, Any]] = None,
        authorization_chain: Optional[dict[str, Any]] = None,
        regulatory_scaffolding: Optional[dict[str, Any]] = None,
        causal_graph: Optional[dict[str, Any]] = None,
        job: Optional[Mapping[str, Any]] = None,
        policy_context: Optional[Mapping[str, Any]] = None,
        expected_policy_hash: Optional[str] = None,
    ) -> AttestationReceipt:
        """Async version of :meth:`VerdifaxClient.attest`.

        Accepts the same optional ``attested_context`` block ,
        see :class:`verdifax.models.AttestedContext`, the same
        optional ``ai_output_text`` for AIVP governance, and the same
        optional ``reproducibility_context``, with the parameters in the
        same order as the sync method, so a positional call sends the same
        fields from either client.
        """
        request_body = self._build_execute_body(
            payload=payload,
            program_id=program_id,
            route_id=route_id,
            registry_record_hash=registry_record_hash,
            attested_context=attested_context,
            reproducibility_context=reproducibility_context,
            ai_output_text=ai_output_text,
            request_substance=request_substance,
            authorization_chain=authorization_chain,
            regulatory_scaffolding=regulatory_scaffolding,
            causal_graph=causal_graph,
            job=job,
            policy_context=policy_context,
            expected_policy_hash=expected_policy_hash,
        )
        request_body = attach_signature(self._signing_key, request_body)
        try:
            response = await self._http.post("/execute", json=request_body)
        except httpx.HTTPError as exc:
            raise wrap_transport_error(exc) from exc
        return attest_receipt(response, request_body)

    async def register_request_key(self) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.register_request_key`."""
        body = request_key_body(self._signing_key)
        try:
            response = await self._http.post(REQUEST_KEY_PATH, json=body)
        except httpx.HTTPError as exc:
            raise wrap_transport_error(exc) from exc
        return parse_response(response)

    async def rotate_request_key(self, new_signing_key: bytes) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.rotate_request_key`."""
        return await self._rotate_request_key(
            REQUEST_KEY_PATH, new_signing_key, "rotate_request_key"
        )

    async def _rotate_request_key(
        self, path: str, new_signing_key: bytes, method: str
    ) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient._rotate_request_key`."""
        new_key = load_signing_key(new_signing_key)
        body = request_key_rotation_body(self._signing_key, new_key, method)
        result = await self._send_json("POST", path, body)
        self._signing_key = new_key
        return result

    async def clear_request_key(self) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.clear_request_key`."""
        result = await self._send_json(
            "DELETE", REQUEST_KEY_PATH, request_key_clear_body(self._signing_key)
        )
        self._signing_key = None
        return result

    async def verify_run(self, run_id: int) -> VerifyResponse:
        """Async version of :meth:`VerdifaxClient.verify_run`.

        Calls ``GET /runs/{run_id}/verify``. The server re-derives the
        manifest hash from the run's stored manifest fields and compares it
        with the recorded seal. For an independent offline check of the
        sealed audit bundle, use the open-source ``verdifax-verify`` CLI.
        """
        validate_run_id(run_id)
        try:
            response = await self._http.get(f"/runs/{run_id}/verify")
        except httpx.HTTPError as exc:
            raise wrap_transport_error(exc) from exc
        return VerifyResponse.model_validate(parse_response(response))

    async def verify(
        self,
        manifest_hash: str,
        payload: Union[str, bytes],
        program_id: str,
        route_id: str,
        registry_record_hash: str,
        attested_context: Optional[AttestedContext] = None,
    ) -> NoReturn:
        """Unsupported since 0.6.0; always raises :class:`UnsupportedOperationError`.

        See :meth:`VerdifaxClient.verify`. Use :meth:`verify_run` instead.
        """
        raise UnsupportedOperationError(VERIFY_UNSUPPORTED_MESSAGE)

    async def execute(
        self,
        payload: Union[str, bytes],
        program_id: str,
        route_id: str,
        registry_record_hash: str,
        attested_context: Optional[AttestedContext] = None,
        reproducibility_context: Optional[Any] = None,
        ai_output_text: Optional[str] = None,
        request_substance: Optional[dict[str, Any]] = None,
        authorization_chain: Optional[dict[str, Any]] = None,
        regulatory_scaffolding: Optional[dict[str, Any]] = None,
        causal_graph: Optional[dict[str, Any]] = None,
        job: Optional[Mapping[str, Any]] = None,
        policy_context: Optional[Mapping[str, Any]] = None,
        expected_policy_hash: Optional[str] = None,
    ) -> ExecutionManifest:
        """Async lower-level alternative returning just the manifest."""
        receipt = await self.attest(
            payload=payload,
            program_id=program_id,
            route_id=route_id,
            registry_record_hash=registry_record_hash,
            attested_context=attested_context,
            reproducibility_context=reproducibility_context,
            ai_output_text=ai_output_text,
            request_substance=request_substance,
            authorization_chain=authorization_chain,
            regulatory_scaffolding=regulatory_scaffolding,
            causal_graph=causal_graph,
            job=job,
            policy_context=policy_context,
            expected_policy_hash=expected_policy_hash,
        )
        return receipt.manifest

    async def get_run(self, run_id: int) -> Run:
        """Async version of :meth:`VerdifaxClient.get_run`."""
        validate_run_id(run_id)
        try:
            response = await self._http.get(f"/runs/{run_id}")
        except httpx.HTTPError as exc:
            raise wrap_transport_error(exc) from exc
        return Run.model_validate(parse_response(response))

    async def list_runs(
        self, limit: Optional[int] = None, offset: Optional[int] = None, lenient: bool = False
    ) -> RunList:
        """Async version of :meth:`VerdifaxClient.list_runs`."""
        params = query_params(limit=limit, offset=offset, lenient="1" if lenient else None)
        try:
            response = await self._http.get("/runs", params=params)
        except httpx.HTTPError as exc:
            raise wrap_transport_error(exc) from exc
        return RunList.model_validate(parse_response(response))

    async def search_runs(
        self,
        manifest_hash: Optional[str] = None,
        program_id: Optional[str] = None,
        route_id: Optional[str] = None,
        status: Optional[str] = None,
        from_: Optional[str] = None,
        to: Optional[str] = None,
        limit: Optional[int] = None,
        offset: Optional[int] = None,
        lenient: bool = False,
    ) -> RunList:
        """Async version of :meth:`VerdifaxClient.search_runs`."""
        params = query_params(
            manifest_hash=manifest_hash,
            program_id=program_id,
            route_id=route_id,
            status=status,
            limit=limit,
            offset=offset,
            lenient="1" if lenient else None,
            **{"from": from_, "to": to},
        )
        try:
            response = await self._http.get("/runs/search", params=params)
        except httpx.HTTPError as exc:
            raise wrap_transport_error(exc) from exc
        return RunList.model_validate(parse_response(response))

    async def export_runs(
        self,
        from_: Optional[str] = None,
        to: Optional[str] = None,
        job_id: Optional[str] = None,
    ) -> RunsExport:
        """Async version of :meth:`VerdifaxClient.export_runs`."""
        params = query_params(format="json", job_id=job_id, **{"from": from_, "to": to})
        try:
            response = await self._http.get("/runs/export", params=params)
        except httpx.HTTPError as exc:
            raise wrap_transport_error(exc) from exc
        return RunsExport.model_validate(parse_response(response))

    async def export_runs_csv(
        self,
        from_: Optional[str] = None,
        to: Optional[str] = None,
        job_id: Optional[str] = None,
    ) -> RunsExportCSV:
        """Async version of :meth:`VerdifaxClient.export_runs_csv`."""
        params = query_params(format="csv", job_id=job_id, **{"from": from_, "to": to})
        try:
            response = await self._http.get("/runs/export", params=params)
        except httpx.HTTPError as exc:
            raise wrap_transport_error(exc) from exc
        return parse_export_csv(response)

    async def execute_batch(self, runs: Sequence[BatchRow]) -> ExecuteBatchResponse:
        """Async version of :meth:`VerdifaxClient.execute_batch`."""
        body = batch_body(runs, self._signing_key)
        try:
            response = await self._http.post("/execute/batch", json=body)
        except httpx.HTTPError as exc:
            raise wrap_transport_error(exc) from exc
        return batch_response(parse_response(response), body)

    def job(self, job_id: str) -> AsyncJob:
        """Async version of :meth:`VerdifaxClient.job`: each step is a coroutine."""
        return AsyncJob(self, job_id)

    async def verify_determinism(
        self,
        payload: Union[str, bytes],
        program_id: str,
        route_id: str,
        registry_record_hash: str,
        *,
        reproducibility_context: Optional[ReproducibilityContext] = None,
        ai_output_text: Optional[str] = None,
        attested_context: Optional[AttestedContext] = None,
        request_substance: Optional[dict[str, Any]] = None,
        authorization_chain: Optional[dict[str, Any]] = None,
        regulatory_scaffolding: Optional[dict[str, Any]] = None,
        causal_graph: Optional[dict[str, Any]] = None,
        policy_context: Optional[Mapping[str, Any]] = None,
        expected_policy_hash: Optional[str] = None,
    ) -> DeterminismResult:
        """Async version of :func:`verdifax.research.verify_determinism`.

        One signature covers the request, and the server claims its nonce
        once. Both runs are recorded.
        """
        body = determinism_body(
            payload,
            program_id,
            route_id,
            registry_record_hash,
            reproducibility_context=reproducibility_context,
            ai_output_text=ai_output_text,
            attested_context=attested_context,
            request_substance=request_substance,
            authorization_chain=authorization_chain,
            regulatory_scaffolding=regulatory_scaffolding,
            causal_graph=causal_graph,
            policy_context=policy_context,
            expected_policy_hash=expected_policy_hash,
        )
        body = attach_signature(self._signing_key, body)
        try:
            response = await self._http.post("/execute/verify-determinism", json=body)
        except httpx.HTTPError as exc:
            raise wrap_transport_error(exc) from exc
        return determinism_result(response, body)

    async def _get(self, path: str, params: Optional[dict[str, Any]] = None) -> httpx.Response:
        try:
            return await self._http.get(path, params=params)
        except httpx.HTTPError as exc:
            raise wrap_transport_error(exc) from exc

    async def _get_json(self, path: str, params: Optional[dict[str, Any]] = None) -> dict[str, Any]:
        return parse_response(await self._get(path, params))

    async def _send_json(self, method: str, path: str, body: Any = None) -> dict[str, Any]:
        try:
            response = await self._http.request(method, path, json=body)
        except httpx.HTTPError as exc:
            raise wrap_transport_error(exc) from exc
        return parse_response(response)

    async def version(self) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.version`."""
        return await self._get_json("/version")

    async def get_openapi(self) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.get_openapi`."""
        return await self._get_json("/openapi.json")

    async def get_stats(self) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.get_stats`."""
        return await self._get_json("/stats")

    async def get_allowed_tools(self) -> Optional[list[str]]:
        """Async version of :meth:`VerdifaxClient.get_allowed_tools`: ``None`` when the key has no allowlist."""
        response = await self._get("/stats")
        parse_response(response)
        return allowed_tools_from_header(response.headers.get(ALLOWED_TOOLS_HEADER))

    async def list_attestations(
        self, limit: Optional[int] = None, offset: Optional[int] = None, lenient: bool = False
    ) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.list_attestations`."""
        return await self._get_json(
            "/attestations",
            query_params(limit=limit, offset=offset, lenient="1" if lenient else None),
        )

    async def get_attestation(self, attestation_id: int) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.get_attestation`."""
        validate_positive_id(attestation_id, "attestation_id")
        return await self._get_json(f"/attestations/{attestation_id}")

    async def get_allow_token(self, run_id: int) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.get_allow_token`."""
        return await self._get_json(run_path(run_id, "/allow-token"))

    async def get_deny_receipt(self, run_id: int) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.get_deny_receipt`."""
        return await self._get_json(run_path(run_id, "/deny-receipt"))

    async def get_ccv_halt_receipt(self, run_id: int) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.get_ccv_halt_receipt`."""
        return await self._get_json(run_path(run_id, "/ccv-halt-receipt"))

    async def get_macc_halt_receipt(self, run_id: int) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.get_macc_halt_receipt`."""
        return await self._get_json(run_path(run_id, "/macc-halt-receipt"))

    async def get_aivp_t4_halt_receipt(self, run_id: int) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.get_aivp_t4_halt_receipt`."""
        return await self._get_json(run_path(run_id, "/aivp-t4-halt-receipt"))

    async def get_attestation_gap_receipt(self, run_id: int) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.get_attestation_gap_receipt`."""
        return await self._get_json(run_path(run_id, "/attestation-gap-receipt"))

    async def get_ces_audit_record(self, run_id: int) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.get_ces_audit_record`."""
        return await self._get_json(run_path(run_id, "/ces-audit-record"))

    async def get_run_report(self, run_id: int) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.get_run_report`."""
        body = await self._get_json(run_path(run_id, "/report"))
        return answer_object(body, "report", "GET /runs/{id}/report")

    async def download_audit_pdf(
        self,
        run_id: int,
        format: str = "comprehensive",
        ai_output_text: Optional[str] = None,
        fallback: Optional[str] = None,
    ) -> bytes:
        """Async version of :meth:`VerdifaxClient.download_audit_pdf`."""
        return await self._report_pdf(
            run_path(run_id, "/report.pdf"), format, ai_output_text, fallback
        )

    async def download_public_audit_pdf(
        self,
        token: str,
        format: str = "comprehensive",
        ai_output_text: Optional[str] = None,
        fallback: Optional[str] = None,
    ) -> bytes:
        """Async version of :meth:`VerdifaxClient.download_public_audit_pdf`."""
        return await self._report_pdf(public_report_path(token), format, ai_output_text, fallback)

    async def _report_pdf(
        self, path: str, format: str, ai_output_text: Optional[str], fallback: Optional[str]
    ) -> bytes:
        method, params, body = report_request(format, ai_output_text, fallback)
        try:
            response = await self._http.request(method, path, params=params, json=body)
        except httpx.HTTPError as exc:
            raise wrap_transport_error(exc) from exc
        return checked_response(response).content

    async def get_run_artifacts(self, run_id: int) -> str:
        """Async version of :meth:`VerdifaxClient.get_run_artifacts`."""
        return checked_response(await self._get(run_path(run_id, "/artifacts"))).text

    async def get_public_bundle(self, run_id: int) -> str:
        """Async version of :meth:`VerdifaxClient.get_public_bundle`."""
        return checked_response(await self._get(run_path(run_id, "/bundle.json"))).text

    async def get_public_bundle_by_token(self, token: str) -> str:
        """Async version of :meth:`VerdifaxClient.get_public_bundle_by_token`."""
        if not token:
            raise ValidationError("token is required")
        path = f"/public/runs/{token_segment(token)}/bundle.json"
        return checked_response(await self._get(path)).text

    async def get_public_receipt_by_token(self, token: str) -> str:
        """Async version of :meth:`VerdifaxClient.get_public_receipt_by_token`."""
        if not token:
            raise ValidationError("token is required")
        path = f"/public/runs/{token_segment(token)}/receipt.json"
        return checked_response(await self._get(path)).text

    async def get_public_signoff_by_token(self, token: str) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.get_public_signoff_by_token`."""
        if not token:
            raise ValidationError("token is required")
        return await self._get_json(f"/public/runs/{token_segment(token)}/signoff.json")

    async def get_public_signoff(self, run_id: int) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.get_public_signoff`."""
        validate_positive_id(run_id, "run_id")
        return await self._get_json(f"/runs/{run_id}/signoff.json")

    async def list_deletion_receipts(self, run_id: int) -> list[dict[str, Any]]:
        """Async version of :meth:`VerdifaxClient.list_deletion_receipts`."""
        body = await self._get_json(run_path(run_id, "/deletion-receipts"))
        receipts: list[dict[str, Any]] = body.get("receipts") or []
        return receipts

    async def dcae_verify(self, bundle: Mapping[str, Any]) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.dcae_verify`."""
        return await self._send_json("POST", "/dcae/verify", dict(bundle))

    # ── policies ───────────────────────────────────────────────────────────
    async def upload_policy(self, document: str) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.upload_policy`."""
        return await self._send_json("POST", POLICIES_PATH, policy_upload_body(document))

    async def list_policies(self) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.list_policies`."""
        return await self._get_json(POLICIES_PATH)

    async def get_policy(self, document_hash: str) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.get_policy`."""
        return await self._get_json(policy_path(document_hash))

    async def test_policy(
        self,
        inputs: Mapping[str, Any],
        document: Optional[str] = None,
        document_hash: Optional[str] = None,
        ai_output_declared: bool = False,
    ) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.test_policy`. It seals nothing."""
        body = policy_test_body(inputs, document, document_hash, ai_output_declared)
        return await self._send_json("POST", f"{POLICIES_PATH}/test", body)

    async def get_policy_history(self) -> list[dict[str, Any]]:
        """Async version of :meth:`VerdifaxClient.get_policy_history`.

        Save the list with ``json.dump`` to a file and check it with
        ``verdifax-verify --policy-history FILE``.
        """
        return policy_history(parse_response(await self._get(f"{POLICIES_PATH}/history")))

    async def activate_policy(self, document_hash: str) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.activate_policy`.

        Rolling back is activating an earlier document. A 409 raises
        :class:`APIError` and is not retried.
        """
        path = policy_path(document_hash, "/activate")
        listing = await self.list_policies()
        body = policy_activation_body(self._signing_key, listing, document_hash)
        return activation_record(await self._send_json("POST", path, body))

    # ── account (owner key) ────────────────────────────────────────────────
    async def get_account(self) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.get_account`."""
        return await self._get_json(ACCOUNT_PATH)

    async def _owner_account(self, account_id: Optional[str]) -> str:
        """The account label an owner's change signs: the one given, or ``GET /account``'s."""
        if account_id is not None:
            return check_account_label(account_id)
        return account_label(await self._get_json(ACCOUNT_PATH))

    async def set_account_setting(
        self, setting: str, value: str, account_id: Optional[str] = None
    ) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.set_account_setting`.

        The owner key's request key signs the change on this machine.
        """
        change = account_setting_change(setting, value)
        key = refuse_unsigned_owner_change(self._signing_key, "set_account_setting")
        account = await self._owner_account(account_id)
        body = account_setting_body(key, account, change, value)
        answer = await self._send_json("PUT", account_setting_path(setting), body)
        return account_setting_answer(answer, body, change, key)

    # ── account stop (round 64) ────────────────────────────────────────────
    async def _owner_key_id(self, key_id: Optional[int]) -> int:
        """The owner key's id a stop or resume signs: the one given, or ``GET /account/keys``'s."""
        if key_id is not None:
            validate_positive_id(key_id, "key_id")
            return key_id
        return owner_key_id(await self._get_json(f"{ACCOUNT_PATH}/keys"))

    async def stop_account(
        self,
        signoffs: str = "accept",
        webhooks: str = "continue",
        reason: Optional[str] = None,
        *,
        unsigned: bool = False,
        key_id: Optional[int] = None,
        account_id: Optional[str] = None,
    ) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.stop_account`.

        Signed by the owner key's request key unless ``unsigned=True``; the
        sealed record is checked against what was sent.
        """
        scope = stop_scope(signoffs, webhooks)
        text = _reason(reason)
        if unsigned is not True and unsigned is not False:
            raise ValidationError("unsigned must be a bool")
        if key_id is not None:
            validate_positive_id(key_id, "key_id")
        if account_id is not None:
            check_account_label(account_id)
        signature = None
        key = None
        sealed_key: Optional[int] = None
        if not unsigned:
            if self._signing_key is None:
                raise ValidationError(
                    "stop_account needs a client with a signing_key, the owner key's request "
                    "key, to sign the stop; pass unsigned=True for an unsigned stop, which "
                    "the record seals as the server's word"
                )
            key = self._signing_key
            account = await self._owner_account(account_id)
            sealed_key = await self._owner_key_id(key_id)
            subject = account_stop_subject("stop", sealed_key, scope[0], scope[1], reason=text)
            signature = owner_stop_signature(key, account, ACCOUNT_STOPPED_CHANGE, subject)
        body = stop_body(scope[0], scope[1], text, signature)
        answer = await self._send_json("POST", ACCOUNT_STOP_PATH, body)
        return stop_answer(
            answer,
            action="stop",
            decided_by=DECIDED_BY_OWNER,
            reason=text,
            scope=scope,
            key_id=sealed_key,
            sent_signature=signature,
            key=key,
            unsigned=unsigned,
        )

    async def resume_account(
        self,
        lifts_sequence: Optional[int] = None,
        reason: Optional[str] = None,
        *,
        key_id: Optional[int] = None,
        account_id: Optional[str] = None,
    ) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.resume_account`. Always signed."""
        text = _reason(reason)
        if lifts_sequence is not None:
            validate_positive_id(lifts_sequence, "lifts_sequence")
        if key_id is not None:
            validate_positive_id(key_id, "key_id")
        if account_id is not None:
            check_account_label(account_id)
        if self._signing_key is None:
            raise ValidationError(
                "resume_account needs a client with a signing_key: the owner key's request "
                "key signs every resume"
            )
        key = self._signing_key
        account = await self._owner_account(account_id)
        sealed_key = await self._owner_key_id(key_id)
        if lifts_sequence is None:
            lifts_sequence = owner_stop_hold(await self._get_json(ACCOUNT_STOP_PATH))
        subject = account_stop_subject(
            "resume", sealed_key, lifts_sequence=lifts_sequence, reason=text
        )
        signature = owner_stop_signature(key, account, ACCOUNT_RESUMED_CHANGE, subject)
        answer = await self._send_json(
            "POST", ACCOUNT_RESUME_PATH, resume_body(lifts_sequence, text, signature)
        )
        return stop_answer(
            answer,
            action="resume",
            decided_by=DECIDED_BY_OWNER,
            reason=text,
            key_id=sealed_key,
            lifts_sequence=lifts_sequence,
            sent_signature=signature,
            key=key,
        )

    async def get_account_stop(self) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.get_account_stop`."""
        return await self._get_json(ACCOUNT_STOP_PATH)

    # ── board summary and response times (round 64) ────────────────────────
    async def create_summary(self, from_: str, to: str) -> SummaryAnswer:
        """Async version of :meth:`VerdifaxClient.create_summary`."""
        body = summary_body(from_, to)
        return summary_answer(await self._send_json("POST", SUMMARIES_PATH, body))

    async def list_summaries(self, limit: Optional[int] = None) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.list_summaries`."""
        return summary_list(await self._get_json(SUMMARIES_PATH, summary_limit(limit)))

    async def get_summary(self, id: int) -> PeriodSummary:
        """Async version of :meth:`VerdifaxClient.get_summary`."""
        return summary_document(await self._get_json(summary_path(id)))

    async def get_summary_head(self, id: int) -> FeedHead:
        """Async version of :meth:`VerdifaxClient.get_summary_head`."""
        return summary_head_document(await self._get_json(summary_path(id, "/head")))

    async def download_summary_report(self, id: int) -> bytes:
        """Async version of :meth:`VerdifaxClient.download_summary_report`."""
        response = checked_response(await self._get(summary_path(id, "/report.pdf")))
        return pdf_bytes(response.content, "GET /account/summaries/{id}/report.pdf")

    async def get_response_times(
        self, from_: str, to: str, target: Optional[int] = None, pack: bool = False
    ) -> ResponseTimesReport:
        """Async version of :meth:`VerdifaxClient.get_response_times`."""
        query = response_times_query(from_, to, target, pack)
        return response_times_report(await self._get_json(RESPONSE_TIMES_PATH, query))

    async def set_account_time_zone(self, time_zone: str) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.set_account_time_zone`."""
        return await self._send_json(
            "PUT", ACCOUNT_TIME_ZONE_PATH, account_time_zone_body(time_zone)
        )

    async def create_account_key(
        self,
        name: str,
        expires_at: Optional[str] = None,
        allowed_tools: Optional[Sequence[str]] = None,
    ) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.create_account_key`.

        ``allowed_tools`` is checked before sending, and the answer must carry
        it sorted.
        """
        body: dict[str, Any] = dict(account_key_body(name, expires_at))
        if allowed_tools is None:
            return await self._send_json("POST", f"{ACCOUNT_PATH}/keys", body)
        body["allowed_tools"] = allowed_tools_list(allowed_tools)
        answer = await self._send_json("POST", f"{ACCOUNT_PATH}/keys", body)
        return allowed_tools_answer(answer, body["allowed_tools"])

    async def list_account_keys(self) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.list_account_keys`."""
        return await self._get_json(f"{ACCOUNT_PATH}/keys")

    async def revoke_account_key(self, key_id: int) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.revoke_account_key`."""
        return await self._send_json("DELETE", account_key_path(key_id))

    async def register_account_request_key(self) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.register_account_request_key`."""
        body = request_key_body(self._signing_key, "register_account_request_key")
        return await self._send_json("POST", ACCOUNT_REQUEST_KEY_PATH, body)

    async def rotate_account_request_key(self, new_signing_key: bytes) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.rotate_account_request_key`."""
        return await self._rotate_request_key(
            ACCOUNT_REQUEST_KEY_PATH, new_signing_key, "rotate_account_request_key"
        )

    async def clear_account_request_key(self) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.clear_account_request_key`."""
        result = await self._send_json(
            "DELETE", ACCOUNT_REQUEST_KEY_PATH, request_key_clear_body(self._signing_key)
        )
        self._signing_key = None
        return result

    async def list_account_runs(
        self, limit: Optional[int] = None, offset: Optional[int] = None, lenient: bool = False
    ) -> RunList:
        """Async version of :meth:`VerdifaxClient.list_account_runs`."""
        params = query_params(limit=limit, offset=offset, lenient="1" if lenient else None)
        return RunList.model_validate(await self._get_json(f"{ACCOUNT_PATH}/runs", params))

    async def export_account_runs(
        self,
        from_: Optional[str] = None,
        to: Optional[str] = None,
        job_id: Optional[str] = None,
    ) -> AccountRunsExport:
        """Async version of :meth:`VerdifaxClient.export_account_runs`."""
        params = query_params(format="json", job_id=job_id, **{"from": from_, "to": to})
        body = await self._get_json(f"{ACCOUNT_PATH}/runs/export", params)
        return AccountRunsExport.model_validate(body)

    async def export_account_runs_csv(
        self,
        from_: Optional[str] = None,
        to: Optional[str] = None,
        job_id: Optional[str] = None,
    ) -> RunsExportCSV:
        """Async version of :meth:`VerdifaxClient.export_account_runs_csv`."""
        params = query_params(format="csv", job_id=job_id, **{"from": from_, "to": to})
        return parse_export_csv(
            await self._get(f"{ACCOUNT_PATH}/runs/export", params), "export_account_runs"
        )

    async def upload_account_policy(self, document: str) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.upload_account_policy`."""
        return await self._send_json("POST", ACCOUNT_POLICIES_PATH, policy_upload_body(document))

    async def list_account_policies(self) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.list_account_policies`."""
        return await self._get_json(ACCOUNT_POLICIES_PATH)

    async def test_account_policy(
        self,
        inputs: Mapping[str, Any],
        document: Optional[str] = None,
        document_hash: Optional[str] = None,
        ai_output_declared: bool = False,
    ) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.test_account_policy`. It seals nothing."""
        body = policy_test_body(inputs, document, document_hash, ai_output_declared)
        return await self._send_json("POST", f"{ACCOUNT_POLICIES_PATH}/test", body)

    async def get_account_policy_history(self) -> list[dict[str, Any]]:
        """Async version of :meth:`VerdifaxClient.get_account_policy_history`."""
        response = await self._get(f"{ACCOUNT_POLICIES_PATH}/history")
        return policy_history(parse_response(response))

    async def get_account_policy(self, document_hash: str) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.get_account_policy`."""
        return await self._get_json(policy_path(document_hash, base=ACCOUNT_POLICIES_PATH))

    async def activate_account_policy(self, document_hash: str) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.activate_account_policy`.

        The owner key's request key signs the change. A 409 raises
        :class:`APIError` and is not retried.
        """
        path = policy_path(document_hash, "/activate", ACCOUNT_POLICIES_PATH)
        refuse_unsigned_account_change(self._signing_key)
        listing = await self.list_account_policies()
        body = policy_activation_body(
            self._signing_key, listing, document_hash, f"GET {ACCOUNT_POLICIES_PATH}"
        )
        return activation_record(await self._send_json("POST", path, body))

    # ── sign-off ───────────────────────────────────────────────────────────
    async def register_approver(self, name: str, approver_key: ApproverKeyLike) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.register_approver`.

        The proof is computed on this machine, or a ready-made proof is
        verified here and refused before sending if it does not verify. Only
        the public key, the name and the proof are sent.
        """
        body = approver_body(name, approver_key, self._signing_key)
        return await self._send_json("POST", APPROVERS_PATH, body)

    async def list_approvers(self) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.list_approvers`."""
        return await self._get_json(APPROVERS_PATH)

    async def revoke_approver(self, approver_id: int) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.revoke_approver`."""
        return await self._send_json("DELETE", approver_path(approver_id))

    async def sign_off(
        self,
        target: SignOffTargetLike,
        decision: str,
        approver_key: bytes,
        note: Optional[str] = None,
        as_owner: bool = False,
    ) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.sign_off`.

        Every input is checked before anything is sent. The note's text is
        never sent, only its SHA-256. A 409 raises :class:`APIError` and is
        not retried; a sign-off refused during a stop raises
        :class:`SignOffRefusedError` with the sealed refusal.
        """
        newest_path, submit_path = newest_signoff_path(as_owner), submit_signoff_path(as_owner)
        prepared = prepare_signoff(target, decision, approver_key, note, self._signing_key)
        newest = await self._get_json(newest_path)
        body = signoff_body(prepared, newest, f"GET {newest_path}")
        try:
            answer = await self._send_json("POST", submit_path, body)
        except APIError as exc:
            raise_signoff_refusal(exc, body)
            raise
        return signoff_record(answer, body)

    async def publish_run(self, run_id: int) -> dict[str, Any]:
        """Make one of the account's records public; see :meth:`verdifax.VerdifaxClient.publish_run`."""
        return await self._send_json("POST", publication_path(run_id, "publish"))

    async def unpublish_run(self, run_id: int) -> dict[str, Any]:
        """Withdraw a record from its public link; see :meth:`verdifax.VerdifaxClient.unpublish_run`."""
        return await self._send_json("POST", publication_path(run_id, "unpublish"))

    async def register_account_program(
        self,
        program_id: str,
        program_version: str,
        program_hash: str,
        hardware_class: str,
        routes: Sequence[str],
        account_id: Optional[str] = None,
    ) -> dict[str, Any]:
        """Register a program record in the account's own list with ``POST /account/programs`` (owner key).

        A run of an account whose program check is required (``program-check``,
        see :meth:`set_account_setting`; production's default) is refused
        unless it names an active record of its own account's list by its
        ``registry_record_hash``. This client computes the record's hash
        (:func:`program_record_hash`) and signs ``program.registered`` over it
        with its ``signing_key``, the owner key's request key; the change is
        sealed in the account's signal feed. Registering the same record again
        changes nothing and seals nothing.

        Args:
            program_id: 64 lowercase hex characters naming the program; runs
                send it as ``program_id``.
            program_version: The owner's label for this version, 1 to 64 bytes.
            program_hash: 64 lowercase hex characters: the SHA-256 of the
                program's content as the owner defines it.
            hardware_class: ``SEV_SNP_VM`` (the program runs only on a
                server that can make hardware reports; the account's
                hardware requirement decides whether a run must carry
                one), ``NONE_DEVELOPMENT`` (with or without hardware) or
                ``TPM2_PHYSICAL`` (refused at run time until attestable).
            routes: The routes the program may run on, 1 to 256, each once.
            account_id: The account's label, such as ``account-7``. Without
                it the client reads it from ``GET /account`` first.

        Returns:
            The server's object: ``ok``, ``record`` (with ``record_hash``, the
            value runs send as ``registry_record_hash``) and
            ``account_change``, the sealed record, or ``None`` when the record
            was already registered. Both are checked against what was sent.

        Raises:
            ValidationError: If a field is not one the server takes, or this
                client has no ``signing_key``, before anything is sent.
            VerdifaxError: If the answer's record has another hash, or the
                sealed change does not carry what was sent.
            APIError: For a non-2xx response, for example 409 when the same
                program and version are registered with other content.
            ConnectionError: If the API was unreachable.
        """
        listed = check_program_record(
            program_id, program_version, program_hash, hardware_class, routes
        )
        key = refuse_unsigned_owner_change(self._signing_key, "register_account_program")
        account = await self._owner_account(account_id)
        body = program_registration_body(
            key, account, program_id, program_version, program_hash, hardware_class, listed
        )
        answer = await self._send_json("POST", ACCOUNT_PROGRAMS_PATH, body)
        return program_registration_answer(answer, body, key)

    async def revoke_account_program(
        self, record_hash: str, account_id: Optional[str] = None
    ) -> dict[str, Any]:
        """Revoke a program record of the account's list with ``POST /account/programs/revoke`` (owner key).

        The owner signs ``program.revoked`` over the record hash; the change
        is sealed in the account's signal feed, and a later run naming the
        record is refused.

        Args:
            record_hash: The program record's hash.
            account_id: The account's label, such as ``account-7``. Without
                it the client reads it from ``GET /account`` first.

        Returns:
            The server's object: ``ok``, ``record_hash``, ``revoked`` and
            ``account_change``, checked against what was sent.

        Raises:
            ValidationError: If ``record_hash`` is not 64 lowercase hex
                characters, or this client has no ``signing_key``.
            VerdifaxError: If the sealed change does not carry what was sent.
            APIError: 404 for a record the list does not hold, 409 for one
                already revoked.
            ConnectionError: If the API was unreachable.
        """
        validate_hex64(record_hash, "record_hash")
        key = refuse_unsigned_owner_change(self._signing_key, "revoke_account_program")
        account = await self._owner_account(account_id)
        body = program_revocation_body(key, account, record_hash)
        answer = await self._send_json("POST", ACCOUNT_PROGRAMS_REVOKE_PATH, body)
        return program_revocation_answer(answer, body, key)

    async def list_account_programs(self) -> dict[str, Any]:
        """The account's own program records, from ``GET /account/programs`` (owner key).

        Returns:
            The server's object: ``ok``, ``count``, ``records`` (newest
            first, each with ``record_hash`` and ``status`` ``active`` or
            ``revoked``) and ``program_check``, the check the account's runs
            run under: ``value`` (``required`` or ``not_required``) and
            ``source`` (``account``, ``default`` or ``server``).
        """
        return await self._get_json(ACCOUNT_PROGRAMS_PATH)

    async def delete_run(
        self, run_id: int, record_hash: str, account_id: Optional[str] = None
    ) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.delete_run`.

        The owner key's request key signs the deletion on this machine.
        """
        check_run_deletion(run_id, record_hash)
        key = refuse_unsigned_owner_change(self._signing_key, "delete_run")
        account = await self._owner_account(account_id)
        body = run_deletion_body(key, account, run_id, record_hash)
        answer = await self._send_json("POST", run_deletion_path(run_id), body)
        return run_deletion_answer(answer, body, run_id, key)

    async def get_signoffs(self, run_id: int, as_owner: bool = False) -> list[dict[str, Any]]:
        """Async version of :meth:`VerdifaxClient.get_signoffs`."""
        path = run_signoffs_path(run_id, as_owner)
        return signoff_list(parse_response(await self._get(path)), "sign-off list")

    async def get_newest_signoff(self, as_owner: bool = False) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.get_newest_signoff`."""
        return await self._get_json(newest_signoff_path(as_owner))

    async def get_signoff_history(self) -> list[dict[str, Any]]:
        """Async version of :meth:`VerdifaxClient.get_signoff_history`."""
        body = parse_response(await self._get(SIGNOFF_HISTORY_PATH))
        return signoff_list(body, "sign-off history")

    # ── signal feed ────────────────────────────────────────────────────────
    async def _read_signals(self, request: SignalsRequest) -> dict[str, Any]:
        try:
            response = await self._http.get(
                request.path, params=request.params, timeout=request.timeout
            )
        except httpx.HTTPError as exc:
            raise wrap_transport_error(exc) from exc
        return signal_page(parse_response(response), f"GET {request.path}")

    async def get_signals(
        self,
        after: int = 0,
        limit: Optional[int] = None,
        wait: int = 0,
        as_owner: bool = False,
    ) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.get_signals`.

        The HTTP timeout of this call is at least ``wait`` plus 30 seconds.
        """
        request = signals_request(after, limit, wait, as_owner, self.timeout)
        return await self._read_signals(request)

    def follow_signals(
        self,
        after: int = 0,
        wait: int = FOLLOW_WAIT_DEFAULT,
        as_owner: bool = False,
        on_head: Optional[Callable[[FeedHead], None]] = None,
        after_event_hash: Optional[str] = None,
    ) -> AsyncSignalFollower:
        """Async version of :meth:`VerdifaxClient.follow_signals`: an async iterator.

        Use it with ``async for``; stop by leaving the loop, or with
        ``aclose()``. The arguments are checked when this is called, before
        anything is sent. An error carries ``last_sequence``, the last
        sequence read, and ``head``, the head kept. A page's head statement
        is never yielded as an event; the returned
        :class:`~verdifax.AsyncSignalFollower` keeps a head by the same rule
        as the sync client, holds it in ``head`` and passes each newly kept
        one to ``on_head``; ``after_event_hash`` works as on the sync client.
        """
        follow_request(after, wait, as_owner, on_head, after_event_hash)

        async def read_page(place: int) -> dict[str, Any]:
            request = signals_request(place, None, wait, as_owner, self.timeout)
            return await self._read_signals(request)

        source = f"GET {signals_path(as_owner)}"
        return AsyncSignalFollower(
            read_page, after, wait, source, on_head=on_head, after_event_hash=after_event_hash
        )

    async def create_feed_key(self, name: str, expires_at: Optional[str] = None) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.create_feed_key`.

        A feed key reads the account's feed and nothing else.
        """
        return await self._send_json("POST", FEED_KEYS_PATH, feed_key_body(name, expires_at))

    async def revoke_feed_key(self, id: int) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.revoke_feed_key`."""
        return await self._send_json("DELETE", feed_key_path(id))

    async def create_webhook(
        self, url: str, types: Optional[Sequence[str]] = None, account_id: Optional[str] = None
    ) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.create_webhook`, signed by the owner's request key."""
        key = refuse_unsigned_owner_change(self._signing_key, "create_webhook")
        webhook_body(url, types)
        account = await self._owner_account(account_id)
        body = signed_webhook_body(key, account, url, types)
        answer = await self._send_json("POST", WEBHOOKS_PATH, body)
        return webhook_change_answer(
            answer, body, WEBHOOK_SUBSCRIBED, webhook_value(body["url"], body["types"]), key
        )

    async def list_webhooks(self) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.list_webhooks`."""
        return await self._get_json(WEBHOOKS_PATH)

    async def delete_webhook(self, id: int, account_id: Optional[str] = None) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.delete_webhook`, signed by the owner's request key."""
        path = webhook_path(id)
        key = refuse_unsigned_owner_change(self._signing_key, "delete_webhook")
        account = await self._owner_account(account_id)
        body, value = webhook_end_body(key, account, find_webhook(await self.list_webhooks(), id))
        answer = await self._send_json("DELETE", path, body)
        return webhook_change_answer(answer, body, WEBHOOK_DELETED, value, key)

    async def list_webhook_deliveries(self, id: int, limit: Optional[int] = None) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.list_webhook_deliveries`."""
        path, params = deliveries_request(id, limit)
        return await self._get_json(path, params or None)

    async def get_failure_receipt(self, run_id: int) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.get_failure_receipt`."""
        return await self._get_json(failure_receipt_path(run_id))

    async def admin_create_account(
        self, name: str, tier: Optional[str] = None, expires_at: Optional[str] = None
    ) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.admin_create_account`."""
        body = admin_account_body(name, tier, expires_at)
        return await self._send_json("POST", "/admin/accounts", body)

    async def admin_list_accounts(self) -> list[dict[str, Any]]:
        """Async version of :meth:`VerdifaxClient.admin_list_accounts`."""
        return admin_accounts(await self._get_json("/admin/accounts"))

    async def admin_create_key(self, name: str, account_id: Optional[int] = None) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.admin_create_key`."""
        return await self._send_json("POST", "/admin/keys", admin_key_body(name, account_id))

    async def admin_list_keys(self) -> list[dict[str, Any]]:
        """Async version of :meth:`VerdifaxClient.admin_list_keys`."""
        body = await self._get_json("/admin/keys")
        keys: list[dict[str, Any]] = body.get("keys") or []
        return keys

    async def admin_revoke_key(self, key_id: int) -> None:
        """Async version of :meth:`VerdifaxClient.admin_revoke_key`."""
        validate_positive_id(key_id, "key_id")
        await self._send_json("DELETE", f"/admin/keys/{key_id}")

    async def admin_clear_request_key(self, key_id: int) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.admin_clear_request_key`."""
        validate_positive_id(key_id, "key_id")
        return await self._send_json("DELETE", f"/admin/keys/{key_id}/request-key")

    async def admin_delete_run(self, run_id: int) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.admin_delete_run`."""
        return admin_run_deletion_answer(
            await self._send_json("POST", admin_run_deletion_path(run_id))
        )

    async def admin_replace_owner_key(self, account_id: int) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.admin_replace_owner_key`. It never returns a link or a key."""
        return await self._send_json("POST", admin_owner_key_replacement_path(account_id))

    async def admin_stop_account(
        self,
        account_id: int,
        signoffs: str = "accept",
        webhooks: str = "continue",
        reason: Optional[str] = None,
    ) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.admin_stop_account`."""
        path = admin_stop_path(account_id, "stop")
        scope = stop_scope(signoffs, webhooks)
        text = _reason(reason)
        answer = await self._send_json("POST", path, stop_body(scope[0], scope[1], text))
        return stop_answer(
            answer, action="stop", decided_by=DECIDED_BY_VERDIFAX, reason=text, scope=scope
        )

    async def admin_resume_account(
        self, account_id: int, lifts_sequence: Optional[int] = None, reason: Optional[str] = None
    ) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.admin_resume_account`."""
        path = admin_stop_path(account_id, "resume")
        if lifts_sequence is not None:
            validate_positive_id(lifts_sequence, "lifts_sequence")
        text = _reason(reason)
        answer = await self._send_json("POST", path, resume_body(lifts_sequence, text))
        return stop_answer(
            answer,
            action="resume",
            decided_by=DECIDED_BY_VERDIFAX,
            reason=text,
            lifts_sequence=lifts_sequence,
        )

    async def admin_erase(
        self,
        run_id: int,
        field_path: str,
        ciphertext_hash: str,
        dsar_reference: Optional[str] = None,
    ) -> dict[str, Any]:
        """Async version of :meth:`VerdifaxClient.admin_erase`."""
        body = admin_erase_body(run_id, field_path, ciphertext_hash, dsar_reference)
        out = await self._send_json("POST", "/admin/erase", body)
        return answer_object(out, "deletion_receipt", "POST /admin/erase")

    async def attest_claude_response(
        self,
        prompt: str,
        response: Union[str, bytes],
        program_id: str,
        route_id: str,
        registry_record_hash: str,
        *,
        govern: bool = False,
        job: Optional[Mapping[str, Any]] = None,
        policy_context: Optional[Mapping[str, Any]] = None,
        expected_policy_hash: Optional[str] = None,
    ) -> AttestationReceipt:
        """Async version of :meth:`VerdifaxClient.attest_claude_response`."""
        return await self.attest(
            program_id=program_id,
            route_id=route_id,
            registry_record_hash=registry_record_hash,
            job=job,
            policy_context=policy_context,
            expected_policy_hash=expected_policy_hash,
            **provider_attest_args("anthropic", prompt, response, govern),
        )

    async def attest_openai_response(
        self,
        prompt: str,
        response: Union[str, bytes],
        program_id: str,
        route_id: str,
        registry_record_hash: str,
        *,
        govern: bool = False,
        job: Optional[Mapping[str, Any]] = None,
        policy_context: Optional[Mapping[str, Any]] = None,
        expected_policy_hash: Optional[str] = None,
    ) -> AttestationReceipt:
        """Async version of :meth:`VerdifaxClient.attest_openai_response`."""
        return await self.attest(
            program_id=program_id,
            route_id=route_id,
            registry_record_hash=registry_record_hash,
            job=job,
            policy_context=policy_context,
            expected_policy_hash=expected_policy_hash,
            **provider_attest_args("openai", prompt, response, govern),
        )

    # ── internal helpers ───────────────────────────────────────────────────
    @staticmethod
    def _build_execute_body(*args: Any, **kwargs: Any) -> dict[str, Any]:
        return VerdifaxClient._build_execute_body(*args, **kwargs)


__all__ = ["AsyncVerdifaxClient"]
