"""Synchronous Verdifax API client.

Example:
    >>> from verdifax import VerdifaxClient
    >>> client = VerdifaxClient()  # production; pass base_url for a local orchestrator
    >>> receipt = client.attest(
    ...     payload="hello verdifax",
    ...     program_id="a" * 64,
    ...     route_id="route-test",
    ...     registry_record_hash="b" * 64,
    ... )
    >>> receipt.manifest_hash  # doctest: +SKIP
    '7f...'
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
    apply_policy_fields,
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
    refuse_origin_hashes,
    refuse_unsigned_account_change,
    refuse_unsigned_owner_change,
    report_request,
    reproducibility_block,
    run_deletion_answer,
    run_deletion_body,
    run_deletion_path,
    run_path,
    token_segment,
)
from ._retry import (
    DEFAULT_MAX_RETRIES,
    DEFAULT_RETRY_BASE_DELAY,
    RetryingClient,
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
    FeedHead,
    SignalFollower,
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
    job_block,
    normalize_payload,
    validate_hex64,
    validate_positive_id,
    validate_route_id,
    validate_run_id,
)
from ._version import __version__
from .exceptions import APIError, UnsupportedOperationError, ValidationError
from .jobs import Job
from .models import (
    AccountRunsExport,
    AttestationReceipt,
    AttestedContext,
    ExecuteBatchResponse,
    ExecuteRequest,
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
    verify_determinism,
)

# The default points at production (2026-10-15, v0.5.1): an SDK whose
# three-line quickstart silently talked to localhost produced a
# connection-refused for every new user who followed the docs, and a
# silent wrong default is worse than an explicit one. Local
# development opts in via $VERDIFAX_BASE_URL or the base_url argument.
DEFAULT_BASE_URL = "https://api.verdifax.com"
# A sealed run makes two public-log entries and, with govern=True, an AI
# review; on a slow day that takes longer than 30 seconds, and a client
# that gave up then reported an error for a run the server went on to
# seal. 90 seconds keeps the SDK from being the limit.
DEFAULT_TIMEOUT = 90.0
ENV_BASE_URL = "VERDIFAX_BASE_URL"
ENV_BASE_URL_FALLBACK = "VERDIFAX_API_URL"
ENV_API_KEY = "VERDIFAX_API_KEY"
ENV_TIMEOUT_MS = "VERDIFAX_TIMEOUT_MS"
ENV_USER_AGENT = "VERDIFAX_USER_AGENT"
ENV_MAX_RETRIES = "VERDIFAX_MAX_RETRIES"

# Raised by every verify() variant (sync, async, module-level) as of 0.6.0.
VERIFY_UNSUPPORTED_MESSAGE = (
    "verify() is no longer supported (verdifax 0.6.0). It re-ran the pipeline "
    "and compared manifest hashes, which cannot match: every run seals its own "
    "admission clock, nonce, and public-log entry into its manifest hash. Use "
    "verify_run(run_id) to have the server re-derive a recorded run's manifest "
    "hash and compare it with the recorded seal, or "
    "verdifax.research.verify_determinism() to check that the pipeline replays "
    "deterministically."
)


def env_base_url() -> Optional[str]:
    """``$VERDIFAX_BASE_URL``, then ``$VERDIFAX_API_URL``."""
    return os.environ.get(ENV_BASE_URL) or os.environ.get(ENV_BASE_URL_FALLBACK)


class VerdifaxClient:
    """Synchronous client for the Verdifax pipeline REST API.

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
        transport: Optional custom ``httpx.BaseTransport`` (useful for
            tests, e.g. with the ``respx`` library).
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
        transport: Optional[httpx.BaseTransport] = None,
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
            "User-Agent": user_agent or f"verdifax-python/{__version__}",
        }
        if self.api_key:
            headers["X-Verdifax-Key"] = self.api_key

        self._http = RetryingClient(
            max_retries=max_retries,
            retry_base_delay=retry_base_delay,
            base_url=self.base_url,
            timeout=timeout,
            headers=headers,
            transport=transport,
        )

    # ── lifecycle ──────────────────────────────────────────────────────────
    def close(self) -> None:
        """Release the underlying HTTP connection pool."""
        self._http.close()

    def __enter__(self) -> "VerdifaxClient":
        return self

    def __exit__(
        self,
        exc_type: Optional[Type[BaseException]],
        exc_val: Optional[BaseException],
        exc_tb: Optional[TracebackType],
    ) -> None:
        self.close()

    # ── public API ─────────────────────────────────────────────────────────
    def health(self) -> dict[str, Any]:
        """Liveness check. Returns the JSON body of ``GET /health``."""
        try:
            response = self._http.get("/health")
        except httpx.HTTPError as exc:
            raise wrap_transport_error(exc) from exc
        return parse_response(response)

    def attest(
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
        """Run the nine-stage pipeline against ``payload`` and return a receipt.

        Args:
            payload: The payload to attest. Strings are sent as text; bytes
                are sent as text if UTF-8-decodable, otherwise base64.
            program_id: 64-char lowercase hex registry-authorized program ID.
            route_id: Non-empty deterministic route identifier.
            registry_record_hash: 64-char lowercase hex §0 registry record hash.
            attested_context: Optional caller-supplied actor / model /
                decision block recorded verbatim into the EPA artifact.
                See :class:`verdifax.models.AttestedContext` for the
                schema. When omitted, the run is recorded as
                ``self_attested_deterministic`` (no actor or model
                declared).
            reproducibility_context: Optional
                :class:`verdifax.research.ReproducibilityContext`
                instance carrying the caller-declared runtime
                fingerprint (container image hash, language pins,
                git SHA, etc.). Bound into the bundle's Category-6
                section. Build via
                :func:`verdifax.research.capture_environment` for
                auto-detection.
            ai_output_text: Optional AI output text to govern via the
                AIVP stage. When supplied, the orchestrator routes
                the run through the configured AIVP adapter (the live
                Claude adapter in production) and seals the adapter ID
                plus the AI-output hash into the manifest. When
                omitted, the run is attested without AI-output
                governance.
            request_substance: Optional prompt, output, cost, latency and
                origin metadata. Leave out ``origin.source_ip_hash`` and
                ``origin.user_agent_hash``: the server computes those, and
                they are refused here.
            authorization_chain: Optional approval chain.
            regulatory_scaffolding: Optional regulatory metadata.
            causal_graph: Optional record of what led to this run.
            job: Optional place of this run in a job map:
                ``{"job_id", "step_id", "previous_record_hashes",
                "external_previous", "final"}``. The two lists are sorted
                and repeats removed for you. :meth:`job` builds this block.
            policy_context: Optional facts for the active policy's rules:
                ``actor_type``, ``mfa_satisfied``, ``session_age_seconds``,
                ``object_type``, ``object_id``, ``classification`` and
                ``data_quality`` (your declaration about the data the decision
                used: ``source``, ``as_of`` and named ``checks``). An
                unknown key or a value the server refuses raises here.
                ``actor_type``, ``mfa_satisfied`` and ``session_age_seconds``
                describe the attested actor, so they need an
                ``attested_context`` that names one. A rule on these judges
                what was declared. It cannot show the declared facts are true.
            expected_policy_hash: Optional ``policy_hash`` of the policy this
                run must be decided under. When another policy is active the
                server refuses the run with 409.

        ``request_substance``, ``authorization_chain``,
        ``regulatory_scaffolding`` and ``causal_graph`` are recorded as
        supplied, and Verdifax does not check them.

        Returns:
            An :class:`AttestationReceipt` containing the sealed manifest,
            with ``record_hash`` and, when the call was signed,
            ``signed_request``.

        Raises:
            ValidationError: If any input fails client-side validation.
            StageError: If a specific pipeline stage rejected the request.
                ``record_hash`` on the error holds the hash of a refused or
                halted run, and ``signed_request`` the exact text of a signed
                one.
            APIError: For any other non-2xx response from the API.
            ConnectionError: If the API was unreachable.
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
            response = self._http.post("/execute", json=request_body)
        except httpx.HTTPError as exc:
            raise wrap_transport_error(exc) from exc
        return attest_receipt(response, request_body)

    def register_request_key(self) -> dict[str, Any]:
        """Register this client's public key on its API key.

        Sends the public key with a proof that this client holds the private
        key. From then on the server refuses a run on this API key without a
        request signature.

        For a key in a customer's account, the server seals the change in the
        account's feed as an ``account.changed`` event, decided by the
        account's side (``owner``), in one transaction with the change:
        ``request_key.registered``, whose ``value`` is the public key. When
        the record cannot be sealed, the change is not made.

        Raises:
            ValidationError: If this client has no ``signing_key``.
            APIError: For a non-2xx response. A 409 means the key is an
                approver key in the account, or another change to the API
                key's request key came first ("the request key changed since
                this change was signed"); the message is the server's, and the
                call is not retried.
            ConnectionError: If the API was unreachable.
        """
        body = request_key_body(self._signing_key)
        try:
            response = self._http.post(REQUEST_KEY_PATH, json=body)
        except httpx.HTTPError as exc:
            raise wrap_transport_error(exc) from exc
        return parse_response(response)

    def rotate_request_key(self, new_signing_key: bytes) -> dict[str, Any]:
        """Replace the registered public key, approved by the current key.

        Sends the new public key with its proof, and an approval signed by
        this client's current key. After success this client signs with the
        new key. After a failure it keeps the current one.

        For a key in a customer's account, the server seals the change in the
        account's feed as an ``account.changed`` event, decided by the
        account's side (``owner``), in one transaction with the change:
        ``request_key.rotated``, whose ``value`` is the new public key and
        whose ``request_key_approval`` is the current key's approval this
        client sent (``public_key``, ``signature``, ``signed_at``,
        ``nonce``). When the record cannot be sealed, the change is not made.

        Args:
            new_signing_key: 32 raw bytes of the new Ed25519 private key.

        Raises:
            ValidationError: If this client has no ``signing_key``, or the
                new key is not 32 raw bytes.
            APIError: For a non-2xx response. A 409 means another change to
                the request key came first ("the request key changed since
                this change was signed"): the message is the server's, the
                call is not retried, and this client keeps its current key.
            ConnectionError: If the API was unreachable.
        """
        return self._rotate_request_key(REQUEST_KEY_PATH, new_signing_key, "rotate_request_key")

    def _rotate_request_key(self, path: str, new_signing_key: bytes, method: str) -> dict[str, Any]:
        """Send a rotation to ``path`` and switch to the new key only after a 2xx.

        Shared by :meth:`rotate_request_key` and
        :meth:`rotate_account_request_key`: the new key's proof, and the
        current key's approval of the change.
        """
        new_key = load_signing_key(new_signing_key)
        body = request_key_rotation_body(self._signing_key, new_key, method)
        result = self._send_json("POST", path, body)
        self._signing_key = new_key
        return result

    def clear_request_key(self) -> dict[str, Any]:
        """Clear the registered public key, so signatures stop being required.

        With a ``signing_key`` the current key approves the clear, which the
        server requires. After success this client drops its signing key and
        sends unsigned requests, because the server refuses a signature on an
        API key with no registered key. After a failure it keeps the key.

        For a key in a customer's account, the server seals the change in the
        account's feed as an ``account.changed`` event, decided by the
        account's side (``owner``), in one transaction with the change:
        ``request_key.cleared`` with an empty ``value`` and the current key's
        ``request_key_approval``. A clear by Verdifax
        (:meth:`admin_clear_request_key`) is decided by ``verdifax_admin`` and
        carries no approval. When the record cannot be sealed, the change is
        not made.

        Raises:
            APIError: For a non-2xx response. A 409 means another change to
                the request key came first ("the request key changed since
                this change was signed"): the message is the server's, the
                call is not retried, and this client keeps its key.
            ConnectionError: If the API was unreachable.
        """
        result = self._send_json(
            "DELETE", REQUEST_KEY_PATH, request_key_clear_body(self._signing_key)
        )
        self._signing_key = None
        return result

    def verify_run(self, run_id: int) -> VerifyResponse:
        """Ask the server to re-derive a recorded run's manifest hash and check its seal.

        Calls ``GET /runs/{run_id}/verify`` with this client's API key.
        The orchestrator loads the run's stored manifest fields, recomputes
        the manifest hash from them under the formula version the run was
        sealed with, and compares the result with the manifest hash it
        recorded for that run. ``verified`` is ``True`` exactly when the two
        are equal.

        What this proves: the stored manifest fields still hash to the
        recorded seal, as computed by the Verdifax server. It does not
        re-run the pipeline, it does not see the original payload (only its
        hash is stored), and it is not independent of Verdifax. For an
        independent offline check of the sealed audit bundle, use the
        open-source ``verdifax-verify`` CLI
        (https://github.com/Verdifax/verdifax-verify).

        A run recorded as a stage error has no stored manifest; the server
        then returns ``verified=False`` with a ``reason`` and no
        ``recomputed_hash``.

        Args:
            run_id: The server-side run ID, available as
                :attr:`AttestationReceipt.run_id` on the receipt returned by
                :meth:`attest`.

        Returns:
            A :class:`VerifyResponse`.

        Raises:
            ValidationError: If ``run_id`` is not a positive integer.
            APIError: For a non-2xx response, for example 401 without a
                valid API key or 404 when the run does not exist or belongs
                to another key.
            ConnectionError: If the API was unreachable.
        """
        validate_run_id(run_id)
        try:
            response = self._http.get(f"/runs/{run_id}/verify")
        except httpx.HTTPError as exc:
            raise wrap_transport_error(exc) from exc
        return VerifyResponse.model_validate(parse_response(response))

    def verify(
        self,
        manifest_hash: str,
        payload: Union[str, bytes],
        program_id: str,
        route_id: str,
        registry_record_hash: str,
        attested_context: Optional[AttestedContext] = None,
    ) -> NoReturn:
        """Unsupported since 0.6.0; always raises :class:`UnsupportedOperationError`.

        This method used to re-run the pipeline on the same inputs and
        compare the new manifest hash with ``manifest_hash``. Against the
        production orchestrator that comparison can never succeed, because
        every run seals its own admission clock, nonce, and public-log
        entry into its manifest hash. The signature is kept so existing
        callers get this explanation instead of a ``TypeError``.

        Use :meth:`verify_run` to have the server re-derive a recorded run's
        seal, or :func:`verdifax.research.verify_determinism` to check that
        the pipeline replays deterministically.

        Raises:
            UnsupportedOperationError: Always.
        """
        raise UnsupportedOperationError(VERIFY_UNSUPPORTED_MESSAGE)

    def execute(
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
        """Lower-level alternative to :meth:`attest` that returns just the manifest.

        Use :meth:`attest` to keep ``signed_request`` from a sealed run. An
        error from this method carries it as :meth:`attest`'s does.
        """
        return self.attest(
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
        ).manifest

    def get_run(self, run_id: int) -> Run:
        """Fetch one run from ``GET /runs/{run_id}``.

        Raises:
            ValidationError: If ``run_id`` is not a positive integer.
            APIError: For a non-2xx response, for example 404 when the run
                does not exist or belongs to another key.
            ConnectionError: If the API was unreachable.
        """
        validate_run_id(run_id)
        try:
            response = self._http.get(f"/runs/{run_id}")
        except httpx.HTTPError as exc:
            raise wrap_transport_error(exc) from exc
        return Run.model_validate(parse_response(response))

    def list_runs(
        self, limit: Optional[int] = None, offset: Optional[int] = None, lenient: bool = False
    ) -> RunList:
        """List this key's runs from ``GET /runs``. The server caps ``limit`` at 500.

        ``lenient=True`` asks the server to replace a value it cannot read
        instead of raising APIError (400).
        """
        params = query_params(limit=limit, offset=offset, lenient="1" if lenient else None)
        try:
            response = self._http.get("/runs", params=params)
        except httpx.HTTPError as exc:
            raise wrap_transport_error(exc) from exc
        return RunList.model_validate(parse_response(response))

    def search_runs(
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
        """Search this key's runs with ``GET /runs/search``.

        ``manifest_hash`` matches a prefix. ``from_`` and ``to`` are RFC 3339
        times. A value the server cannot read raises APIError (400) unless
        ``lenient=True``, which asks the server to leave it out instead.
        """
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
            response = self._http.get("/runs/search", params=params)
        except httpx.HTTPError as exc:
            raise wrap_transport_error(exc) from exc
        return RunList.model_validate(parse_response(response))

    def export_runs(
        self,
        from_: Optional[str] = None,
        to: Optional[str] = None,
        job_id: Optional[str] = None,
    ) -> RunsExport:
        """List what the server holds for this key in a period, as parsed JSON.

        Calls ``GET /runs/export``. Failures are included, up to 10,000 rows;
        ``truncated`` is ``True`` when the period holds more. The list states
        what was stored, not a verdict, and a call that never reached
        Verdifax cannot appear in it.

        Args:
            from_: RFC 3339 time, inclusive.
            to: RFC 3339 time, exclusive. Defaults to the time of the request.
            job_id: Limit the export to the runs of one job.

        Raises:
            APIError: For a non-2xx response, for example 400 for a time the
                server cannot parse.
            ConnectionError: If the API was unreachable.
        """
        params = query_params(format="json", job_id=job_id, **{"from": from_, "to": to})
        try:
            response = self._http.get("/runs/export", params=params)
        except httpx.HTTPError as exc:
            raise wrap_transport_error(exc) from exc
        return RunsExport.model_validate(parse_response(response))

    def export_runs_csv(
        self,
        from_: Optional[str] = None,
        to: Optional[str] = None,
        job_id: Optional[str] = None,
    ) -> RunsExportCSV:
        """The same rows as :meth:`export_runs`: raw CSV text with its counts.

        ``total`` and ``truncated`` come from the response headers. Check
        ``truncated``: when ``True``, the CSV is missing rows for the period.

        Raises:
            VerdifaxError: If the server does not send those headers, so that
                a cut-off export cannot pass for a complete one.
            APIError: For a non-2xx response.
            ConnectionError: If the API was unreachable.
        """
        params = query_params(format="csv", job_id=job_id, **{"from": from_, "to": to})
        try:
            response = self._http.get("/runs/export", params=params)
        except httpx.HTTPError as exc:
            raise wrap_transport_error(exc) from exc
        return parse_export_csv(response)

    def execute_batch(self, runs: Sequence[BatchRow]) -> ExecuteBatchResponse:
        """Send up to 1,000 runs in one ``POST /execute/batch``.

        Each row is an :class:`ExecuteRequest`, or a mapping with the same
        names as :meth:`attest`. With a ``signing_key`` each row carries its
        own signature and nonce. Only a row's field names, its
        ``attested_context`` names, ``job`` block, ``policy_context`` and
        ``expected_policy_hash`` are checked here: the server reports any
        other bad value in that row's result, and a failed row does not
        raise.

        This is one POST and it is never retried. After a timeout the server
        may have run some or all of the rows.

        Raises:
            ValidationError: If there are no rows, more than 1,000, a field
                the server does not read, or an invalid ``attested_context``,
                ``job`` block, ``policy_context`` or ``expected_policy_hash``.
                Nothing is sent.
            APIError: For a non-2xx response.
            ConnectionError: If the API was unreachable.
        """
        body = batch_body(runs, self._signing_key)
        try:
            response = self._http.post("/execute/batch", json=body)
        except httpx.HTTPError as exc:
            raise wrap_transport_error(exc) from exc
        return batch_response(parse_response(response), body)

    def job(self, job_id: str) -> Job:
        """Start a helper that runs the steps of one job and links them.

        Raises:
            ValidationError: If ``job_id`` is not a valid job name.
        """
        return Job(self, job_id)

    def verify_determinism(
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
        """Same as :func:`verdifax.research.verify_determinism` with this client."""
        return verify_determinism(
            self,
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

    def _get(self, path: str, params: Optional[dict[str, Any]] = None) -> httpx.Response:
        try:
            return self._http.get(path, params=params)
        except httpx.HTTPError as exc:
            raise wrap_transport_error(exc) from exc

    def _get_json(self, path: str, params: Optional[dict[str, Any]] = None) -> dict[str, Any]:
        return parse_response(self._get(path, params))

    def _send_json(self, method: str, path: str, body: Any = None) -> dict[str, Any]:
        try:
            response = self._http.request(method, path, json=body)
        except httpx.HTTPError as exc:
            raise wrap_transport_error(exc) from exc
        return parse_response(response)

    def version(self) -> dict[str, Any]:
        """Deploy details from ``GET /version``."""
        return self._get_json("/version")

    def get_openapi(self) -> dict[str, Any]:
        """The server's own API description, from ``GET /openapi.json``."""
        return self._get_json("/openapi.json")

    def get_stats(self) -> dict[str, Any]:
        """Run counts for this API key, from ``GET /stats``."""
        return self._get_json("/stats")

    def get_allowed_tools(self) -> Optional[list[str]]:
        """The tool allowlist this key's owner granted it, read from ``GET /stats``.

        The server reports it in the ``X-Verdifax-Allowed-Tools`` header,
        comma-separated: verdifax-mcp tool names, and ``account_stop`` when the
        key may place the owner's stop. A key with an allowlist is refused
        (403) on every route outside the routes its tools call.

        Returns:
            The names, or ``None`` when the key has no allowlist and is
            admitted by its scope alone.

        Raises:
            APIError: For a non-2xx response.
            ConnectionError: If the API was unreachable.
        """
        response = self._get("/stats")
        parse_response(response)
        return allowed_tools_from_header(response.headers.get(ALLOWED_TOOLS_HEADER))

    def list_attestations(
        self, limit: Optional[int] = None, offset: Optional[int] = None, lenient: bool = False
    ) -> dict[str, Any]:
        """List attestation receipts from ``GET /attestations``, newest first.

        ``lenient=True`` asks the server to replace a value it cannot read
        instead of raising APIError (400).
        """
        return self._get_json(
            "/attestations",
            query_params(limit=limit, offset=offset, lenient="1" if lenient else None),
        )

    def get_attestation(self, attestation_id: int) -> dict[str, Any]:
        """Fetch one attestation receipt from ``GET /attestations/{id}``."""
        validate_positive_id(attestation_id, "attestation_id")
        return self._get_json(f"/attestations/{attestation_id}")

    def get_allow_token(self, run_id: int) -> dict[str, Any]:
        """The sealed AllowToken of an admitted run."""
        return self._get_json(run_path(run_id, "/allow-token"))

    def get_deny_receipt(self, run_id: int) -> dict[str, Any]:
        """The sealed DenyReceipt of a ``pepg_deny`` run."""
        return self._get_json(run_path(run_id, "/deny-receipt"))

    def get_ccv_halt_receipt(self, run_id: int) -> dict[str, Any]:
        """The sealed CCVHaltReceipt of a ``ccv_halt`` run."""
        return self._get_json(run_path(run_id, "/ccv-halt-receipt"))

    def get_macc_halt_receipt(self, run_id: int) -> dict[str, Any]:
        """The sealed MACCHaltReceipt of a ``macc_halt`` run."""
        return self._get_json(run_path(run_id, "/macc-halt-receipt"))

    def get_aivp_t4_halt_receipt(self, run_id: int) -> dict[str, Any]:
        """The sealed halt receipt of a run the AIVP stage stopped."""
        return self._get_json(run_path(run_id, "/aivp-t4-halt-receipt"))

    def get_attestation_gap_receipt(self, run_id: int) -> dict[str, Any]:
        """The sealed AttestationGapReceipt of an ``attestation_gap`` run."""
        return self._get_json(run_path(run_id, "/attestation-gap-receipt"))

    def get_ces_audit_record(self, run_id: int) -> dict[str, Any]:
        """The CES audit record of a run."""
        return self._get_json(run_path(run_id, "/ces-audit-record"))

    def get_run_report(self, run_id: int) -> dict[str, Any]:
        """The audit report for a run, as JSON."""
        body = self._get_json(run_path(run_id, "/report"))
        return answer_object(body, "report", "GET /runs/{id}/report")

    def download_audit_pdf(
        self,
        run_id: int,
        format: str = "comprehensive",
        ai_output_text: Optional[str] = None,
        fallback: Optional[str] = None,
    ) -> bytes:
        """The audit PDF bytes. ``format`` is brief, auditor, legal or comprehensive.

        With ``ai_output_text``, the AI's exact answer, the report prints it on
        its first page, marked as supplied by the caller, only when its SHA-256
        is the hash the record seals; other text raises APIError (422).

        A format the server does not know raises APIError (400) with the four
        names, unless ``fallback="comprehensive"`` asks for the comprehensive
        report instead.
        """
        return self._report_pdf(run_path(run_id, "/report.pdf"), format, ai_output_text, fallback)

    def download_public_audit_pdf(
        self,
        token: str,
        format: str = "comprehensive",
        ai_output_text: Optional[str] = None,
        fallback: Optional[str] = None,
    ) -> bytes:
        """The audit PDF of a published record a share token points to, with
        the answer printed as :meth:`download_audit_pdf` prints it. No API key needed."""
        return self._report_pdf(public_report_path(token), format, ai_output_text, fallback)

    def _report_pdf(
        self, path: str, format: str, ai_output_text: Optional[str], fallback: Optional[str]
    ) -> bytes:
        method, params, body = report_request(format, ai_output_text, fallback)
        try:
            response = self._http.request(method, path, params=params, json=body)
        except httpx.HTTPError as exc:
            raise wrap_transport_error(exc) from exc
        return checked_response(response).content

    def get_run_artifacts(self, run_id: int) -> str:
        """The sealed audit bundle as the exact JSON text the server sent."""
        return checked_response(self._get(run_path(run_id, "/artifacts"))).text

    def get_public_bundle(self, run_id: int) -> str:
        """The public bundle of a record published by run id, as sent."""
        return checked_response(self._get(run_path(run_id, "/bundle.json"))).text

    def get_public_bundle_by_token(self, token: str) -> str:
        """The public bundle a share token points to, as sent."""
        if not token:
            raise ValidationError("token is required")
        path = f"/public/runs/{token_segment(token)}/bundle.json"
        return checked_response(self._get(path)).text

    def get_public_receipt_by_token(self, token: str) -> str:
        """The sealed receipt of a published stopped run (a refusal, a halt
        or a failure) a share token points to, as sent: the same document the
        key holder reads from the run's receipt route. No API key needed."""
        if not token:
            raise ValidationError("token is required")
        path = f"/public/runs/{token_segment(token)}/receipt.json"
        return checked_response(self._get(path)).text

    def get_public_signoff_by_token(self, token: str) -> dict[str, Any]:
        """The sign-off a published run's audit report prints: the decision in
        force (``decision_in_force``), and for a step of a job the job's
        decision on its final step (``job``). ``decision_in_force`` names the
        kind of sign-off in force (``signed_as``: record, receipt or job), its
        place (``sequence``) and time (``signed_at``) and, when the job's
        decision governs, this result's own latest decision
        (``own_decision``). It is ``None`` when nothing is signed off, and for
        a step whose job's sign-offs could not be read, since the job's
        decision would govern. No API key needed. The note, the
        approver key and the signatures are not served; ``verdifax-verify
        --signoff`` checks them from the account's sign-off records."""
        if not token:
            raise ValidationError("token is required")
        return self._get_json(f"/public/runs/{token_segment(token)}/signoff.json")

    def get_public_signoff(self, run_id: int) -> dict[str, Any]:
        """:meth:`get_public_signoff_by_token` for a run made public before
        share tokens, by its number. No API key needed."""
        validate_positive_id(run_id, "run_id")
        return self._get_json(f"/runs/{run_id}/signoff.json")

    def list_deletion_receipts(self, run_id: int) -> list[dict[str, Any]]:
        """The CRES deletion receipts bound to a run."""
        body = self._get_json(run_path(run_id, "/deletion-receipts"))
        receipts: list[dict[str, Any]] = body.get("receipts") or []
        return receipts

    def dcae_verify(self, bundle: Mapping[str, Any]) -> dict[str, Any]:
        """Submit a proof bundle to ``POST /dcae/verify``. No API key needed."""
        return self._send_json("POST", "/dcae/verify", dict(bundle))

    # ── policies ───────────────────────────────────────────────────────────
    def upload_policy(self, document: str) -> dict[str, Any]:
        """Store a policy document with ``POST /policies``. It changes nothing yet.

        Args:
            document: The policy's exact text. The server hashes these exact
                bytes as ``document_hash``, so the text is sent unchanged.

        Returns:
            The server's object: ``policy_id``, ``policy_version``,
            ``policy_hash``, ``document_hash`` and ``created_at``.

        Raises:
            ValidationError: If ``document`` is not a ``str``. A dict or list
                is refused, because serializing it would change the hash.
            APIError: For a non-2xx response, for example 400 for a field the
                server refuses.
            ConnectionError: If the API was unreachable.
        """
        return self._send_json("POST", POLICIES_PATH, policy_upload_body(document))

    def list_policies(self) -> dict[str, Any]:
        """List this key's policy documents with ``GET /policies``.

        Returns:
            The server's object: ``ok``, ``chain_id``,
            ``newest_activation_hash`` (64 zeros before the first change),
            ``active_document_hash`` (empty under the built-in policy) and
            ``policies``.
        """
        return self._get_json(POLICIES_PATH)

    def get_policy(self, document_hash: str) -> dict[str, Any]:
        """Read one stored document with ``GET /policies/{document_hash}``.

        Returns:
            The upload object plus ``document``, the exact text.

        Raises:
            ValidationError: If ``document_hash`` is not 64 lowercase hex
                characters.
            APIError: For a non-2xx response, for example 404.
            ConnectionError: If the API was unreachable.
        """
        return self._get_json(policy_path(document_hash))

    def test_policy(
        self,
        inputs: Mapping[str, Any],
        document: Optional[str] = None,
        document_hash: Optional[str] = None,
        ai_output_declared: bool = False,
    ) -> dict[str, Any]:
        """Show which rule would fire on sample inputs, with ``POST /policies/test``.

        Pass exactly one of ``document`` (exact text) and ``document_hash``
        (a stored document). It seals nothing.

        Returns:
            The server's object: ``ok``, ``sealed`` (always ``False``),
            ``outcome``, ``fired_rule_id`` and ``reason_code``.

        Raises:
            ValidationError: If both or neither of ``document`` and
                ``document_hash`` are given, or one of them is malformed.
            APIError: For a non-2xx response.
            ConnectionError: If the API was unreachable.
        """
        body = policy_test_body(inputs, document, document_hash, ai_output_declared)
        return self._send_json("POST", f"{POLICIES_PATH}/test", body)

    def get_policy_history(self) -> list[dict[str, Any]]:
        """The chain of this key's policy changes, oldest first.

        Calls ``GET /policies/history`` and returns the list as the server
        sent it. Save it with ``json.dump`` to a file and check it with
        ``verdifax-verify --policy-history FILE``.

        Raises:
            VerdifaxError: If the server did not send a list.
            APIError: For a non-2xx response.
            ConnectionError: If the API was unreachable.
        """
        return policy_history(parse_response(self._get(f"{POLICIES_PATH}/history")))

    def activate_policy(self, document_hash: str) -> dict[str, Any]:
        """Make a stored document the policy in force.

        Reads ``GET /policies`` for the chain and its newest change, then
        sends ``POST /policies/{document_hash}/activate`` naming that change.
        With a ``signing_key`` the request key approves the change, which the
        server requires once a request key is registered.

        Rolling back is activating an earlier document. It is one more change
        in the chain, so the change it undoes stays on the record.

        Returns:
            The ``activation`` object: the change record.

        Raises:
            ValidationError: If ``document_hash`` is not 64 lowercase hex
                characters.
            APIError: For a non-2xx response. A 409 means the chain moved
                (someone else changed it first), the document is not yet
                effective, or similar. It is not retried: read the policies
                again before deciding to repeat the change.
            VerdifaxError: If ``GET /policies`` gave no newest change, or no
                ``chain_id`` for a signing client.
            ConnectionError: If the API was unreachable.
        """
        path = policy_path(document_hash, "/activate")
        body = policy_activation_body(self._signing_key, self.list_policies(), document_hash)
        return activation_record(self._send_json("POST", path, body))

    # ── account (owner key) ────────────────────────────────────────────────
    # An account is a company. Every API key belongs to one account for life.
    # These methods need the account's owner key, which manages the account
    # and cannot run anything: the server refuses it (403) on every other
    # route that needs an API key. The account number is a label Verdifax
    # assigned, not a verified company identity.
    def get_account(self) -> dict[str, Any]:
        """The owner key's account, from ``GET /account``.

        Returns:
            The server's object: ``ok``, ``account_id`` (such as
            ``account-7``), ``id``, ``name``, ``tier``, ``created_at``,
            ``member_keys``, ``owner_keys``, ``chain_id``, the chain of
            the account's policy changes, ``time_zone``, and the owner's two
            settings, ``owner_replacement`` and ``verdifax_deletion``, and
            ``owner_reads``, each ``allowed`` or ``blocked`` (see
            :meth:`set_account_setting`), and ``hardware``, the hardware
            requirement the account's runs run under: ``value``
            (``required``, ``not_required`` or ``required:`` with platforms)
            and ``source`` (``account`` when the owner chose it, ``default``
            when the owner has not, ``server`` when the server requires
            hardware for every run except a determinism check), and
            ``skip_gaps_after_clean_handoff``,
            ``allowed`` or ``blocked`` (see :meth:`set_account_setting`).
        """
        return self._get_json(ACCOUNT_PATH)

    def _owner_account(self, account_id: Optional[str]) -> str:
        """The account label an owner's change signs: the one given, or ``GET /account``'s."""
        if account_id is not None:
            return check_account_label(account_id)
        return account_label(self._get_json(ACCOUNT_PATH))

    def set_account_setting(
        self, setting: str, value: str, account_id: Optional[str] = None
    ) -> dict[str, Any]:
        """Set one of the owner's settings with ``PUT /account/settings/{setting}``.

        Needs the account's owner key, and a client whose ``signing_key`` is
        the owner key's request key: the owner signs the change on this
        machine, and the record seals the signature, so Verdifax, which never
        holds that key, cannot make the change itself. While
        ``owner-replacement`` is ``blocked``, Verdifax cannot replace or
        revoke the account's owner key, or start a replacement, and from
        verifier v0.35.0's server release on it cannot clear the owner key's
        request key either. While
        ``verdifax-deletion`` is ``blocked``, Verdifax cannot delete one of
        the account's records. While ``verdifax-stop`` is ``blocked``,
        Verdifax cannot place its own stop on the account (round 64; the
        server accepts it once its round 64 release is on). While
        ``owner-reads`` is ``allowed``, the owner key reads the record,
        receipts and reports of every run of the account, and the attestation
        receipts of every key of the account; it is ``blocked``
        until the owner allows it. ``hardware`` decides whether the
        account's runs must carry a verified hardware report: ``required``
        (a run whose hardware report fails halts with no record, leaving only its sealed failure receipt),
        ``not_required`` (such a run seals without one, and its record says
        so) or ``required:aws-sev-snp`` (required, and only from that
        platform). Each run's record discloses the requirement it ran under.
        A determinism check is the exception: it takes no hardware report,
        whatever the requirement, and its records disclose no hardware
        requirement.
        While ``skip-gaps-after-clean-handoff`` is ``allowed``, the account
        skips its restore gaps after a handoff that lost nothing (the machine
        that stopped did so in order, and the restored database holds every
        place it had); it is ``blocked`` until the owner allows it, so every
        chain gets its gap after every restore.
        Each change is sealed in the account's signal
        feed as an ``account.changed`` event, decided by the owner.

        Args:
            setting: ``owner-replacement``, ``verdifax-deletion``,
                ``verdifax-stop``, ``owner-reads``, ``hardware`` or
                ``skip-gaps-after-clean-handoff``.
            value: ``allowed`` or ``blocked``; for ``hardware``, a hardware
                value (see above).
            account_id: The account's label, such as ``account-7``. Without
                it the client reads it from ``GET /account`` first.

        Returns:
            The server's object: ``ok``, ``setting``, ``value`` and
            ``account_change``, the sealed record, or ``None`` when the value
            was already set and nothing changed. The record is checked: it
            must carry the change, the value, ``decided_by`` ``owner`` and the
            owner's signature sent, with this client's public key.

        Raises:
            ValidationError: If ``setting``, ``value`` or ``account_id`` is
                not one the server takes, or this client has no
                ``signing_key``, before anything is sent.
            VerdifaxError: If ``GET /account`` gave no usable ``account_id``,
                or the answer has no ``account_change`` or its record does
                not carry what was sent.
            APIError: For a non-2xx response, for example 400 for a
                signature the server does not accept. It is not retried.
            ConnectionError: If the API was unreachable.
        """
        change = account_setting_change(setting, value)
        key = refuse_unsigned_owner_change(self._signing_key, "set_account_setting")
        account = self._owner_account(account_id)
        body = account_setting_body(key, account, change, value)
        answer = self._send_json("PUT", account_setting_path(setting), body)
        return account_setting_answer(answer, body, change, key)

    # ── account stop (round 64) ────────────────────────────────────────────
    def _owner_key_id(self, key_id: Optional[int]) -> int:
        """The owner key's id a stop or resume signs: the one given, or ``GET /account/keys``'s."""
        if key_id is not None:
            validate_positive_id(key_id, "key_id")
            return key_id
        return owner_key_id(self._get_json(f"{ACCOUNT_PATH}/keys"))

    def stop_account(
        self,
        signoffs: str = "accept",
        webhooks: str = "continue",
        reason: Optional[str] = None,
        *,
        unsigned: bool = False,
        key_id: Optional[int] = None,
        account_id: Optional[str] = None,
    ) -> dict[str, Any]:
        """Place the owner's stop on the account with ``POST /account/stop``.

        While any stop stands, every new run is refused with a sealed deny
        receipt (``fired_rule_id`` ``account_stop``, code ``ACCOUNT_STOPPED``,
        HTTP 422); runs already in progress finish and the record counts
        them. No key is revoked or changed. The stop is sealed in the
        account's feed as ``account.stopped``.

        By default the owner key's request key (this client's
        ``signing_key``) signs the stop on this machine. ``unsigned=True``
        sends it without a signature, and the record then seals the fixed
        statement that it is the server's word; a member key its owner
        granted ``account_stop`` sends only an unsigned stop. Only the owner
        lifts the owner's stop (:meth:`resume_account`).

        Args:
            signoffs: ``accept`` (sign-offs on results already sealed are
                accepted) or ``refuse`` (they are refused and each refusal
                sealed).
            webhooks: ``continue`` or ``pause`` (deliveries wait until the stop
                is lifted).
            reason: Optional text of at most 1000 bytes; only its SHA-256 is
                sent and sealed.
            unsigned: Send the stop without the owner's signature.
            key_id: The owner key's id, which the signature names. Without it
                the client reads ``GET /account/keys`` and takes the account's
                one active owner key.
            account_id: The account's label, such as ``account-7``. Without it
                the client reads it from ``GET /account`` first.

        Returns:
            The server's object: ``ok``, ``account_id``, ``stopped``,
            ``holds`` and ``account_stop``, the sealed record, checked to
            carry what was sent.

        Raises:
            ValidationError: For a bad scope, reason or id, or a signed stop
                from a client with no ``signing_key``, before anything is sent.
            VerdifaxError: If the owner key's id or the account label cannot
                be read, or the sealed record does not carry what was sent.
            APIError: For a non-2xx response, for example 409 while the
                owner's stop already stands, 403 for a member key not granted
                ``account_stop``. It is not retried.
            ConnectionError: If the API was unreachable.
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
            account = self._owner_account(account_id)
            sealed_key = self._owner_key_id(key_id)
            subject = account_stop_subject("stop", sealed_key, scope[0], scope[1], reason=text)
            signature = owner_stop_signature(key, account, ACCOUNT_STOPPED_CHANGE, subject)
        body = stop_body(scope[0], scope[1], text, signature)
        answer = self._send_json("POST", ACCOUNT_STOP_PATH, body)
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

    def resume_account(
        self,
        lifts_sequence: Optional[int] = None,
        reason: Optional[str] = None,
        *,
        key_id: Optional[int] = None,
        account_id: Optional[str] = None,
    ) -> dict[str, Any]:
        """Lift the owner's stop with ``POST /account/resume``, signed by the owner.

        The owner key's request key (this client's ``signing_key``) always
        signs a resume. It never lifts Verdifax's stop: the account runs
        again only when no stop stands. Sealed as ``account.resumed``.

        Args:
            lifts_sequence: The feed place of the owner's stop. Without it the
                client reads ``GET /account/stop`` and takes the owner's.
            reason: Optional text of at most 1000 bytes; only its SHA-256 is
                sent and sealed.
            key_id: The owner key's id, as :meth:`stop_account` reads it.
            account_id: The account's label, as :meth:`stop_account` reads it.

        Returns:
            The server's object, as :meth:`stop_account` returns it, the
            sealed record checked to carry what was sent.

        Raises:
            ValidationError: For a bad place, reason or id, or a client with no
                ``signing_key``, before anything is sent.
            VerdifaxError: If no owner stop stands, the key or account cannot
                be read, or the sealed record does not carry what was sent.
            APIError: For a non-2xx response, for example 409 when the place
                names another stop. It is not retried.
            ConnectionError: If the API was unreachable.
        """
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
        account = self._owner_account(account_id)
        sealed_key = self._owner_key_id(key_id)
        if lifts_sequence is None:
            lifts_sequence = owner_stop_hold(self._get_json(ACCOUNT_STOP_PATH))
        subject = account_stop_subject(
            "resume", sealed_key, lifts_sequence=lifts_sequence, reason=text
        )
        signature = owner_stop_signature(key, account, ACCOUNT_RESUMED_CHANGE, subject)
        answer = self._send_json(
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

    def get_account_stop(self) -> dict[str, Any]:
        """The account's stops, from ``GET /account/stop`` (owner key).

        Returns:
            The server's object: ``ok``, ``account_id``, ``stopped`` (true
            while any stop stands), ``holds`` (each standing stop's
            ``holder``, ``owner`` or ``verdifax``, ``stop_sequence``,
            ``stopped_at`` and ``scope``), ``verdifax_stop`` (the owner's
            setting, ``allowed`` or ``blocked``) and ``runs_in_progress``.
        """
        return self._get_json(ACCOUNT_STOP_PATH)

    # ── board summary and response times (round 64) ────────────────────────
    def create_summary(self, from_: str, to: str) -> SummaryAnswer:
        """Seal a period summary of the account's feed with ``POST /account/summaries``.

        Verdifax counts the account's feed for the period from ``from_`` to
        ``to`` (RFC 3339 times; the period must have ended at least 15
        minutes ago), up to a feed head it puts on the public log, and seals
        the figures as ``verdifax.period-summary.v1``. Each figure names the
        digest of the exact events it counts, so ``verdifax-verify``
        recounts it from the feed; this client does not. A figure says what
        the feed shows, such as how many results a registered approver key
        signed approve on; it never says a result was right.

        Returns:
            The server's object: ``id``, ``reused`` (``True`` when a summary
            of the same period over the same feed was already sealed, HTTP
            200; ``False`` when sealed now, HTTP 201) and ``summary``, as
            sealed.

        Raises:
            ValidationError: If ``from_`` or ``to`` is not a non-empty string.
            VerdifaxError: If the answer has no id, no ``reused`` flag or no
                period summary.
            APIError: For a non-2xx response, for example 422 for a period
                that ended less than 15 minutes ago, or 409 while the server
                does not make summaries yet.
            ConnectionError: If the API was unreachable.
        """
        return summary_answer(self._send_json("POST", SUMMARIES_PATH, summary_body(from_, to)))

    def list_summaries(self, limit: Optional[int] = None) -> dict[str, Any]:
        """The account's period summaries, newest first, from ``GET /account/summaries``.

        Returns:
            The server's object: ``summaries`` (each with ``id``, ``from``,
            ``to``, ``head_sequence``, ``stated_at``, ``summary_hash``,
            ``on_public_log`` and ``log_entry_id``) and ``limit`` (at most
            200; 50 by default).

        Raises:
            ValidationError: If ``limit`` is not a positive int.
        """
        return summary_list(self._get_json(SUMMARIES_PATH, summary_limit(limit)))

    def get_summary(self, id: int) -> PeriodSummary:
        """One period summary exactly as sealed, from ``GET /account/summaries/{id}``.

        Save it as returned and check it with ``verdifax-verify``, which
        recounts its figures from the feed it names.

        Raises:
            ValidationError: If ``id`` is not a positive int.
            VerdifaxError: If the answer is not a period summary.
            APIError: For a non-2xx response, such as 404 for a summary of
                another account.
        """
        return summary_document(self._get_json(summary_path(id)))

    def get_summary_head(self, id: int) -> FeedHead:
        """The feed-head statement a summary counted up to, from ``GET /account/summaries/{id}/head``.

        It is served exactly as Verdifax put it on the public log, also after
        later events reach the feed. Save it beside the summary and give it to
        ``verdifax-verify --summary-head`` when the feed page you check does
        not end with it.

        Raises:
            ValidationError: If ``id`` is not a positive int.
            VerdifaxError: If the answer is not a feed-head statement.
            APIError: For a non-2xx response.
        """
        return summary_head_document(self._get_json(summary_path(id, "/head")))

    def download_summary_report(self, id: int) -> bytes:
        """One period summary as a PDF for a board, from ``GET /account/summaries/{id}/report.pdf``.

        The PDF prints the sealed figures as stated; the verifier recounts them.

        Raises:
            ValidationError: If ``id`` is not a positive int.
            VerdifaxError: If the answer is not a PDF.
            APIError: For a non-2xx response.
        """
        response = checked_response(self._get(summary_path(id, "/report.pdf")))
        return pdf_bytes(response.content, "GET /account/summaries/{id}/report.pdf")

    def get_response_times(
        self, from_: str, to: str, target: Optional[int] = None, pack: bool = False
    ) -> ResponseTimesReport:
        """The response-time report, from ``GET /account/signoffs/response-times``.

        For each result of the period, the wait to its first sign-off, its
        first approval and the decision in force, on the public log first
        with the sealed record times beside, counted from the feed up to a
        feed head on the public log, as ``verdifax.response-times.v1``.
        ``target`` is a target in whole seconds for each result that seals
        none, compared with its first sign-off; a result's own sealed target
        is used where it has one. The report states each wait as measured
        and never calls one late. With ``pack=True`` it carries the feed it
        was counted from, so ``verdifax-verify`` recomputes it.

        Raises:
            ValidationError: If ``from_`` or ``to`` is not a non-empty string,
                ``target`` is not 1 to 31622400 seconds, or ``pack`` is not a
                ``bool``.
            VerdifaxError: If the answer is not a response-time report.
            APIError: For a non-2xx response.
        """
        query = response_times_query(from_, to, target, pack)
        return response_times_report(self._get_json(RESPONSE_TIMES_PATH, query))

    def set_account_time_zone(self, time_zone: str) -> dict[str, Any]:
        """Choose the second time zone the account's audit reports show beside
        UTC, with ``PUT /account/time-zone``.

        Needs the account's owner key. Pass an IANA zone such as
        ``Europe/London``, ``"none"`` for UTC alone, or ``""`` to go back to
        the zone of the server's region, which an account that never chose
        sees. It changes how times are displayed, never a sealed value.

        Returns:
            The server's object: ``ok``, ``account_id`` and ``time_zone``.

        Raises:
            ValidationError: If ``time_zone`` is not a ``str`` or is too long.
            APIError: For a non-2xx response, such as a zone the server does
                not know (400).
        """
        return self._send_json("PUT", ACCOUNT_TIME_ZONE_PATH, account_time_zone_body(time_zone))

    def create_account_key(
        self,
        name: str,
        expires_at: Optional[str] = None,
        allowed_tools: Optional[Sequence[str]] = None,
    ) -> dict[str, Any]:
        """Create a member key in the account with ``POST /account/keys``.

        The key takes the account's tier and stays in this account for life.
        On a trial account it needs a request key before it can run, as
        every trial key does.

        Args:
            name: The key's name.
            expires_at: Optional cutoff, RFC 3339 or ``YYYY-MM-DD``.
            allowed_tools: Optional tool allowlist the owner grants the key:
                verdifax-mcp tool names (``verify_record``, ``verify_feed``,
                ``get_record``, ``list_records``, ``read_feed``,
                ``list_pending_signoffs``, ``get_signoffs``, ``test_policy``,
                ``seal_decision``, ``prepare_signoff``) and ``account_stop``,
                which lets the key place the owner's stop and never lift one.
                Owner powers and approver keys are never granted. The server
                seals the list, sorted, in the key's ``key.created`` record and
                then refuses the key (403) on every route outside the routes
                those tools call. Left out, the key is made as before.

        Returns:
            The key with ``secret``, which is shown this once, and
            ``request_key_required``; with an allowlist, ``allowed_tools``,
            checked to be the list sent, sorted.

        Raises:
            ValidationError: If ``name`` is empty, ``expires_at`` is not a
                ``str``, or ``allowed_tools`` is empty, names a tool twice or
                names anything that is not a grantable tool.
            VerdifaxError: If the answer carries another allowlist than was
                sent.
            APIError: For a non-2xx response, for example 409 while the
                server does not accept allowlists yet.
            ConnectionError: If the API was unreachable.
        """
        body: dict[str, Any] = dict(account_key_body(name, expires_at))
        if allowed_tools is None:
            return self._send_json("POST", f"{ACCOUNT_PATH}/keys", body)
        body["allowed_tools"] = allowed_tools_list(allowed_tools)
        answer = self._send_json("POST", f"{ACCOUNT_PATH}/keys", body)
        return allowed_tools_answer(answer, body["allowed_tools"])

    def list_account_keys(self) -> dict[str, Any]:
        """The account's keys, without their secrets, from ``GET /account/keys``.

        Returns:
            The server's object: ``ok``, ``account_id`` and ``keys``. Each key
            has ``owner``, ``run_count``, ``revoked`` and, when it has one,
            ``expires_at``.
        """
        return self._get_json(f"{ACCOUNT_PATH}/keys")

    def revoke_account_key(self, key_id: int) -> dict[str, Any]:
        """Revoke one of the account's member keys with ``DELETE /account/keys/{id}``.

        Raises:
            ValidationError: If ``key_id`` is not a positive integer.
            APIError: For a non-2xx response, for example 404 for a key
                outside the account or an owner key.
            ConnectionError: If the API was unreachable.
        """
        return self._send_json("DELETE", account_key_path(key_id))

    def register_account_request_key(self) -> dict[str, Any]:
        """Register this client's public key on the owner key.

        Sends ``POST /account/request-key`` with the same body as
        :meth:`register_request_key`. The owner key's request key signs every
        change to the account's policy. The registration is sealed in the
        account's feed as ``request_key.registered``, as
        :meth:`register_request_key` describes.

        Raises:
            ValidationError: If this client has no ``signing_key``.
            APIError: For a non-2xx response. A 409 means another change to
                the owner key's request key came first ("the request key
                changed since this change was signed"), with the server's
                message; it is not retried.
            ConnectionError: If the API was unreachable.
        """
        body = request_key_body(self._signing_key, "register_account_request_key")
        return self._send_json("POST", ACCOUNT_REQUEST_KEY_PATH, body)

    def rotate_account_request_key(self, new_signing_key: bytes) -> dict[str, Any]:
        """Replace the owner key's request key with ``POST /account/request-key``.

        Works as :meth:`rotate_request_key`, on the owner key's route: it
        sends the new public key with its proof and an approval signed by
        this client's current key. After success this client signs with the
        new key, so later owner changes are signed with it; after a failure
        it keeps the current one. The rotation is sealed in the account's
        feed as ``request_key.rotated``, with the approval this client sent,
        so a verifier follows the owner key's request-key chain.

        Args:
            new_signing_key: 32 raw bytes of the new Ed25519 private key.

        Raises:
            ValidationError: If this client has no ``signing_key``, or the
                new key is not 32 raw bytes, before anything is sent.
            APIError: For a non-2xx response. A 409 means another change to
                the owner key's request key came first ("the request key
                changed since this change was signed"): the message is the
                server's, the call is not retried, and this client keeps its
                current key.
            ConnectionError: If the API was unreachable.
        """
        return self._rotate_request_key(
            ACCOUNT_REQUEST_KEY_PATH, new_signing_key, "rotate_account_request_key"
        )

    def clear_account_request_key(self) -> dict[str, Any]:
        """Clear the owner key's request key with ``DELETE /account/request-key``.

        Works as :meth:`clear_request_key`: with a ``signing_key`` the current
        key approves the clear, and after success this client drops its
        signing key. Until another request key is registered, the account's
        policy cannot be changed. The clear is sealed in the account's feed
        as ``request_key.cleared``, with the current key's approval.

        Raises:
            APIError: For a non-2xx response. A 409 means another change to
                the owner key's request key came first, with the server's
                message; it is not retried, and this client keeps its key.
            ConnectionError: If the API was unreachable.
        """
        result = self._send_json(
            "DELETE", ACCOUNT_REQUEST_KEY_PATH, request_key_clear_body(self._signing_key)
        )
        self._signing_key = None
        return result

    def list_account_runs(
        self, limit: Optional[int] = None, offset: Optional[int] = None, lenient: bool = False
    ) -> RunList:
        """List the runs of every key in the account from ``GET /account/runs``.

        The server caps ``limit`` at 500. The list covers the runs the
        account's keys made through Verdifax, not runs made elsewhere.
        ``lenient=True`` asks the server to replace a value it cannot read
        instead of raising APIError (400).
        """
        params = query_params(limit=limit, offset=offset, lenient="1" if lenient else None)
        return RunList.model_validate(self._get_json(f"{ACCOUNT_PATH}/runs", params))

    def export_account_runs(
        self,
        from_: Optional[str] = None,
        to: Optional[str] = None,
        job_id: Optional[str] = None,
    ) -> AccountRunsExport:
        """Export the account's runs in a period with ``GET /account/runs/export``.

        Takes the same arguments as :meth:`export_runs` and covers every key
        in the account. The answer adds ``account_id``,
        ``account_policy_documents``, ``account_policy_history`` and
        ``signoffs``, the account's chain of sign-offs. It
        states what was stored, not a verdict, and covers the runs the
        account's keys made through Verdifax, not runs made elsewhere.

        Raises:
            APIError: For a non-2xx response, for example 400 for a time the
                server cannot parse.
            ConnectionError: If the API was unreachable.
        """
        params = query_params(format="json", job_id=job_id, **{"from": from_, "to": to})
        body = self._get_json(f"{ACCOUNT_PATH}/runs/export", params)
        return AccountRunsExport.model_validate(body)

    def export_account_runs_csv(
        self,
        from_: Optional[str] = None,
        to: Optional[str] = None,
        job_id: Optional[str] = None,
    ) -> RunsExportCSV:
        """The same rows as :meth:`export_account_runs`, as raw CSV text with its counts.

        Raises:
            VerdifaxError: If the server does not send the count headers, so
                that a cut-off export cannot pass for a complete one.
            APIError: For a non-2xx response.
            ConnectionError: If the API was unreachable.
        """
        params = query_params(format="csv", job_id=job_id, **{"from": from_, "to": to})
        return parse_export_csv(
            self._get(f"{ACCOUNT_PATH}/runs/export", params), "export_account_runs"
        )

    def upload_account_policy(self, document: str) -> dict[str, Any]:
        """Store an account policy document with ``POST /account/policies``.

        Works as :meth:`upload_policy`. It changes nothing until it is
        activated. An account policy is the customer's own: Verdifax did not
        write, review or approve it.
        """
        return self._send_json("POST", ACCOUNT_POLICIES_PATH, policy_upload_body(document))

    def list_account_policies(self) -> dict[str, Any]:
        """List the account's policy documents with ``GET /account/policies``.

        Returns:
            The same object as :meth:`list_policies`, with ``chain_id`` the
            account's chain, such as ``account-7``.
        """
        return self._get_json(ACCOUNT_POLICIES_PATH)

    def test_account_policy(
        self,
        inputs: Mapping[str, Any],
        document: Optional[str] = None,
        document_hash: Optional[str] = None,
        ai_output_declared: bool = False,
    ) -> dict[str, Any]:
        """Show which rule would fire on sample inputs, with ``POST /account/policies/test``.

        Works as :meth:`test_policy`, on the account's documents. It seals
        nothing.
        """
        body = policy_test_body(inputs, document, document_hash, ai_output_declared)
        return self._send_json("POST", f"{ACCOUNT_POLICIES_PATH}/test", body)

    def get_account_policy_history(self) -> list[dict[str, Any]]:
        """The chain of the account's policy changes, oldest first.

        Calls ``GET /account/policies/history`` and returns the list as the
        server sent it.

        Raises:
            VerdifaxError: If the server did not send a list.
            APIError: For a non-2xx response.
            ConnectionError: If the API was unreachable.
        """
        return policy_history(parse_response(self._get(f"{ACCOUNT_POLICIES_PATH}/history")))

    def get_account_policy(self, document_hash: str) -> dict[str, Any]:
        """Read one of the account's documents with ``GET /account/policies/{document_hash}``.

        Raises:
            ValidationError: If ``document_hash`` is not 64 lowercase hex
                characters.
            APIError: For a non-2xx response, for example 404.
            ConnectionError: If the API was unreachable.
        """
        return self._get_json(policy_path(document_hash, base=ACCOUNT_POLICIES_PATH))

    def activate_account_policy(self, document_hash: str) -> dict[str, Any]:
        """Make a stored account document the account's policy in force.

        Reads ``GET /account/policies`` for the account's chain and its
        newest change, then sends ``POST /account/policies/{document_hash}/activate``
        signed by this client's ``signing_key``, the owner key's request key,
        exactly as :meth:`activate_policy` signs. Every key in the account
        must then pass this policy on top of its own, and a run is admitted
        only when both allow it.

        Returns:
            The ``activation`` object: the change record.

        Raises:
            ValidationError: If ``document_hash`` is not 64 lowercase hex
                characters, or this client has no ``signing_key``: the server
                refuses an unsigned account policy change.
            APIError: For a non-2xx response. A 409 is not retried.
            VerdifaxError: If ``GET /account/policies`` gave no newest change
                or no ``chain_id``.
            ConnectionError: If the API was unreachable.
        """
        path = policy_path(document_hash, "/activate", ACCOUNT_POLICIES_PATH)
        refuse_unsigned_account_change(self._signing_key)
        listing = self.list_account_policies()
        body = policy_activation_body(
            self._signing_key, listing, document_hash, f"GET {ACCOUNT_POLICIES_PATH}"
        )
        return activation_record(self._send_json("POST", path, body))

    # ── sign-off ───────────────────────────────────────────────────────────
    # An approver signs approve or reject on one exact result with a key the
    # account's owner registered. A sign-off shows the holder of a registered
    # approver key signed that decision on that exact result, and Verdifax
    # logged it on the public log. It does not show the review was careful,
    # the result right, or who the person is, and it gates nothing on its
    # own. Methods that serve both a member route and an /account route take
    # as_owner=True for the owner key's route.
    def register_approver(self, name: str, approver_key: ApproverKeyLike) -> dict[str, Any]:
        """Register an approver key to the account with ``POST /account/approvers``.

        Needs the account's owner key. The proof that the key's holder has
        its private key is computed on this machine: pass the approver's 32
        raw private key bytes, or, so the private key never leaves the
        approver's machine, the answer of :func:`verdifax.approver_key_proof`
        that the approver built there. A ready-made proof is verified here,
        and one that does not verify is refused before anything is sent.
        Only the public key, the name and the proof are sent.

        An approver key is never a request key in the same account, so the
        key that requested a run can never sign it off; the server answers
        409 for such a key.

        Args:
            name: The approver's name, as the account lists it. At most 200
                bytes. It is a label, not a verified identity.
            approver_key: The approver's private key, or
                ``{"public_key": ..., "proof": ...}``.

        Returns:
            The approver: ``id``, ``public_key``, ``name``, ``account_id``,
            ``registered_at`` and ``revoked``.

        Raises:
            ValidationError: If ``name`` is empty or too long, the key is not
                valid, a ready-made proof does not verify, or the key is this
                client's own ``signing_key``, before anything is sent.
            APIError: For a non-2xx response, for example 409.
            ConnectionError: If the API was unreachable.
        """
        body = approver_body(name, approver_key, self._signing_key)
        return self._send_json("POST", APPROVERS_PATH, body)

    def list_approvers(self) -> dict[str, Any]:
        """The account's approver keys, revoked ones included, from ``GET /account/approvers``.

        Needs the account's owner key.

        Returns:
            The server's object: ``ok``, ``account_id`` and ``approvers``.
        """
        return self._get_json(APPROVERS_PATH)

    def revoke_approver(self, approver_id: int) -> dict[str, Any]:
        """Revoke an approver key with ``DELETE /account/approvers/{id}``.

        Needs the account's owner key. The key's earlier sign-offs stay on
        the record.

        Raises:
            ValidationError: If ``approver_id`` is not a positive integer.
            APIError: For a non-2xx response, for example 404 for no such
                active approver in the account.
            ConnectionError: If the API was unreachable.
        """
        return self._send_json("DELETE", approver_path(approver_id))

    def sign_off(
        self,
        target: SignOffTargetLike,
        decision: str,
        approver_key: bytes,
        note: Optional[str] = None,
        as_owner: bool = False,
    ) -> dict[str, Any]:
        """Sign a decision on one exact result with an approver key, and submit it.

        Checks every input first, then reads the account's chain and its
        newest sign-off from ``GET /signoffs/newest``, signs on this machine,
        and sends ``POST /signoffs``. With ``as_owner=True`` it uses the owner
        key's routes, ``GET /account/signoffs/newest`` and
        ``POST /account/signoffs``. Any key in the account can submit; the
        approver's signature, not the calling key, decides who signed.

        The approver's private key never leaves this machine. The note's
        text is never sent: the client sends only its SHA-256 as
        ``note_hash``, so keep the text yourself to show it matches.

        A later sign-off on the same result supersedes the earlier one, and
        nothing is deleted.

        Args:
            target: A :class:`SignOffTarget`, or a mapping with ``kind``
                (``record``, ``receipt`` or ``job``), ``run_id``, ``digest``
                and, for a job only, ``job_id``. ``digest`` is what the
                result's public-log entry covers. A record's digest is its
                ``bundle_anchor`` ``anchored_digest``, in the JSON
                :meth:`get_run_artifacts` returns. A receipt's digest is its
                ``hash``, from :meth:`get_deny_receipt` or the other receipt
                methods. A job's digest is its final step's record digest.
            decision: ``approve`` or ``reject``.
            approver_key: The 32 raw bytes of a registered approver's Ed25519
                private key. It must not be this client's ``signing_key``.
            note: Optional text of the approver's note. Only its hash is sent.
                An empty string is refused; leave ``note`` out for no note,
                and the body then carries no ``note_hash``.
            as_owner: Use the owner key's routes.

        Returns:
            The sign-off record, in the form ``verdifax-verify --signoff``
            reads, with its ``signoff_hash``, ``sequence`` and ``anchor``.

        Raises:
            ValidationError: For a bad target, decision, note (an empty one
                included), approver key or ``as_owner``, before anything is
                sent.
            VerdifaxError: If the newest route gave no account chain or no
                usable newest sign-off, or the record sent back is not the
                sign-off sent.
            SignOffRefusedError: A 409 while a stop whose scope refuses
                sign-offs stands on the account: the refusal is sealed in the
                feed as ``signoff.refused``, and the error carries the sealed
                record in ``signoff_refusal``, checked to name this sign-off.
                It is an :class:`APIError`, so code catching that still does.
            APIError: For a non-2xx response. A 409 means the chain moved,
                or the target is not a result of the account or its digest
                is not the one its public-log entry covers. It is not retried.
            ConnectionError: If the API was unreachable.
        """
        newest_path, submit_path = newest_signoff_path(as_owner), submit_signoff_path(as_owner)
        prepared = prepare_signoff(target, decision, approver_key, note, self._signing_key)
        newest = self._get_json(newest_path)
        body = signoff_body(prepared, newest, f"GET {newest_path}")
        try:
            answer = self._send_json("POST", submit_path, body)
        except APIError as exc:
            raise_signoff_refusal(exc, body)
            raise
        return signoff_record(answer, body)

    def publish_run(self, run_id: int) -> dict[str, Any]:
        """Make one of the account's records public with ``POST /account/runs/{id}/publish``.

        Needs the account's owner key; the record may have been made by any
        key of the account. The record is served on a random link, the same
        link a later publish restores. The decision is sealed as a run
        publication (``verdifax.run-publication.v2``, with ``decided_by``
        ``owner``, or ``verdifax_admin`` when a Verdifax admin key withdrew the
        record; a v1 publication carries none and was the owner's), anchored
        on the public log and placed in the account's signal feed as a
        ``run.published`` event. Idempotent: a record already public is answered as it is, with
        ``publication`` ``None``. The service's admin key cannot publish
        another key's record.

        Returns:
            The server's object: ``ok``, ``run_id``, ``public``,
            ``public_bundle_url`` while public and the run has a bundle, or
            ``public_receipt_url`` while public and the run stopped (R156),
            ``verify_url`` and
            ``publication``, the sealed record or ``None``. Save
            ``publication`` as sent; ``verdifax-verify --signals`` reads it
            since v0.24.0.

        Raises:
            ValidationError: If ``run_id`` is not a positive integer.
            APIError: For a non-2xx response, for example 404 for a run of
                another account.
            ConnectionError: If the API was unreachable.
        """
        return self._send_json("POST", publication_path(run_id, "publish"))

    def unpublish_run(self, run_id: int) -> dict[str, Any]:
        """Withdraw one of the account's records from its public link with ``POST /account/runs/{id}/unpublish``.

        Both public routes answer 404 for it afterwards; its link is kept,
        so a later :meth:`publish_run` restores it. Sealed and placed in the
        feed as a ``run.unpublished`` event. Needs the account's owner key.
        Idempotent for a run that is not public.

        Returns:
            The same object as :meth:`publish_run`, with ``public`` false.
        """
        return self._send_json("POST", publication_path(run_id, "unpublish"))

    def register_account_program(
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
        account = self._owner_account(account_id)
        body = program_registration_body(
            key, account, program_id, program_version, program_hash, hardware_class, listed
        )
        answer = self._send_json("POST", ACCOUNT_PROGRAMS_PATH, body)
        return program_registration_answer(answer, body, key)

    def revoke_account_program(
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
        account = self._owner_account(account_id)
        body = program_revocation_body(key, account, record_hash)
        answer = self._send_json("POST", ACCOUNT_PROGRAMS_REVOKE_PATH, body)
        return program_revocation_answer(answer, body, key)

    def list_account_programs(self) -> dict[str, Any]:
        """The account's own program records, from ``GET /account/programs`` (owner key).

        Returns:
            The server's object: ``ok``, ``count``, ``records`` (newest
            first, each with ``record_hash`` and ``status`` ``active`` or
            ``revoked``) and ``program_check``, the check the account's runs
            run under: ``value`` (``required`` or ``not_required``) and
            ``source`` (``account``, ``default`` or ``server``).
        """
        return self._get_json(ACCOUNT_PROGRAMS_PATH)

    def delete_run(
        self, run_id: int, record_hash: str, account_id: Optional[str] = None
    ) -> dict[str, Any]:
        """Delete one of the account's records with ``POST /account/runs/{id}/delete``.

        Needs the account's owner key, and a client whose ``signing_key`` is
        the owner key's request key. The owner signs ``run.deleted`` over the
        run and the hash of the record it read, so the tombstone names the
        exact record; the server refuses a hash that is not the run's (409).
        The record is deleted and its tombstone sealed in the account's
        signal feed as a ``run.deleted`` event, in one write. A public record
        must be withdrawn first with :meth:`unpublish_run`; the server
        answers 409 for it. The owner's own deletions are never blocked.

        Args:
            run_id: The run to delete.
            record_hash: The record's hash: a completed run's ``record_hash``
                from ``POST /execute`` (its manifest hash), or a stopped run's
                receipt hash.
            account_id: The account's label, such as ``account-7``. Without
                it the client reads it from ``GET /account`` first.

        Returns:
            The server's object: ``ok``, ``run_id``, ``deleted`` and
            ``run_deletion``, the sealed tombstone. The tombstone is checked:
            it must carry the run, the record hash, ``decided_by`` ``owner``
            and the owner's signature sent, with this client's public key.

        Raises:
            ValidationError: If ``run_id`` is not a positive integer,
                ``record_hash`` is not 64 lowercase hex characters,
                ``account_id`` is not a label, or this client has no
                ``signing_key``, before anything is sent.
            VerdifaxError: If ``GET /account`` gave no usable ``account_id``,
                or the answer has no ``run_deletion`` record or it does not
                carry what was sent.
            APIError: For a non-2xx response, for example 404 for a run of
                another account. It is not retried.
            ConnectionError: If the API was unreachable.
        """
        check_run_deletion(run_id, record_hash)
        key = refuse_unsigned_owner_change(self._signing_key, "delete_run")
        account = self._owner_account(account_id)
        body = run_deletion_body(key, account, run_id, record_hash)
        answer = self._send_json("POST", run_deletion_path(run_id), body)
        return run_deletion_answer(answer, body, run_id, key)

    def get_signoffs(self, run_id: int, as_owner: bool = False) -> list[dict[str, Any]]:
        """The sign-offs on one run, oldest first, from ``GET /runs/{id}/signoffs``.

        A member key reads the runs it made. With ``as_owner=True`` the
        owner key reads any run of the account from
        ``GET /account/runs/{id}/signoffs``. Save the list with ``json.dump``
        and check it with ``verdifax-verify --signoff FILE``; the latest
        sign-off is the decision in force.

        Raises:
            ValidationError: If ``run_id`` is not a positive integer.
            VerdifaxError: If the server did not send a list.
            APIError: For a non-2xx response, for example 404.
            ConnectionError: If the API was unreachable.
        """
        path = run_signoffs_path(run_id, as_owner)
        return signoff_list(parse_response(self._get(path)), "sign-off list")

    def get_newest_signoff(self, as_owner: bool = False) -> dict[str, Any]:
        """What an approver signs against, from ``GET /signoffs/newest``.

        With ``as_owner=True`` it reads ``GET /account/signoffs/newest``.

        Returns:
            The server's object: ``ok``, ``chain_id`` (such as
            ``account-7``), ``newest_signoff_hash`` (64 zeros before the
            first sign-off) and ``sequence``.
        """
        return self._get_json(newest_signoff_path(as_owner))

    def get_signoff_history(self) -> list[dict[str, Any]]:
        """The account's whole chain of sign-offs, oldest first.

        Calls ``GET /account/signoffs/history``, which needs the owner key,
        and returns the list as the server sent it: sign-offs, with restore
        gaps and interrupted records in the places they close, and last the
        chain's head statement (``verdifax.signoff-head.v1``), anchored on the
        public log, whenever the chain holds a place. If the head could not be
        anchored it is left out, and ``verdifax-verify`` then cannot call the
        history complete. Save it with
        ``json.dump`` and check it with ``verdifax-verify --signoff-history FILE``.

        Raises:
            VerdifaxError: If the server did not send a list.
            APIError: For a non-2xx response.
            ConnectionError: If the API was unreachable.
        """
        body = parse_response(self._get(SIGNOFF_HISTORY_PATH))
        return signoff_list(body, "sign-off history")

    # ── signal feed ────────────────────────────────────────────────────────
    # The feed lists every control signal Verdifax recorded for the account,
    # in order, each with its sealed entry. It cannot show a signal Verdifax
    # never recorded. A feed key reads GET /signals and nothing else; the
    # owner key reads the same feed with as_owner=True. A webhook delivery is
    # a copy: the pull feed and the public log are the record. The checks and
    # the paging live in verdifax/_signals.py.
    def _read_signals(self, request: SignalsRequest) -> dict[str, Any]:
        try:
            response = self._http.get(request.path, params=request.params, timeout=request.timeout)
        except httpx.HTTPError as exc:
            raise wrap_transport_error(exc) from exc
        return signal_page(parse_response(response), f"GET {request.path}")

    def get_signals(
        self,
        after: int = 0,
        limit: Optional[int] = None,
        wait: int = 0,
        as_owner: bool = False,
    ) -> dict[str, Any]:
        """Read one page of the account's feed from ``GET /signals``.

        A feed key reads ``GET /signals``. With ``as_owner=True`` the owner
        key reads the same feed from ``GET /account/signals``. Events come
        oldest first, each a CloudEvent whose ``data`` carries ``kind``,
        ``sequence``, ``previous_signal_hash``, ``event_hash`` and the sealed
        ``entry``. When there is no event after ``after`` the server holds
        the request open up to ``wait`` seconds for the next. The HTTP
        timeout of this call is at least ``wait`` plus 30 seconds, whatever
        the client's own.

        Args:
            after: The last sequence read; 0 reads from the start.
            limit: At most this many events, 1 to 500. The server's default
                is 100.
            wait: Seconds to wait for an event, 0 to 25.
            as_owner: Use the owner key's route.

        Returns:
            The page: ``events``, ``next_after`` (pass it as ``after`` next)
            and ``newest``, the account's newest sequence. A page that
            reaches the feed's end also carries ``head``, the feed's head
            statement (``verdifax.feed-head.v1``): the account, the feed's
            highest event (``sequence``) and that event's hash
            (``head_hash``), ``stated_at``, ``head_statement_hash`` and its
            public-log ``anchor``. It is not an event. A page whose head
            could not be made carries none.

        Raises:
            ValidationError: For a bad ``after``, ``limit``, ``wait`` or
                ``as_owner``, before anything is sent.
            VerdifaxError: If the answer is not a feed page, or its
                ``head`` is malformed or states another end than the page
                reaches.
            APIError: For a non-2xx response, for example 429 for a key
                that already holds two waits open.
            ConnectionError: If the API was unreachable.
        """
        return self._read_signals(signals_request(after, limit, wait, as_owner, self.timeout))

    def follow_signals(
        self,
        after: int = 0,
        wait: int = FOLLOW_WAIT_DEFAULT,
        as_owner: bool = False,
        on_head: Optional[Callable[[FeedHead], None]] = None,
        after_event_hash: Optional[str] = None,
    ) -> SignalFollower:
        """Follow the account's feed from ``after``, yielding each event in order.

        Reads page after page with :meth:`get_signals`, going on from each
        page's ``next_after``, so no event is skipped or repeated, and waits
        up to ``wait`` seconds on the server when there is nothing new. A
        failed read is retried with the client's normal retry policy. Stop by
        leaving the loop, or with ``close()``. The arguments are checked when
        this is called, before anything is sent.

        A page's head statement is never yielded as an event. A head is kept
        only once every event on its page has been handled (the loop asked
        for the item after the page's last event), only when its
        ``sequence`` is the page's ``next_after`` and its ``head_hash`` is the
        ``event_hash`` of the last event handled, and only when it is a
        newer statement than the head already kept; a head repeated on idle
        reads is not kept again. The returned
        :class:`~verdifax.SignalFollower` holds the kept head in ``head``
        (``None`` until one is kept), also after the loop stops, and passes
        each newly kept head to ``on_head``. An error raised while following
        carries it as ``head``.

        Args:
            after: The last sequence already read; 0 reads from the start.
            wait: Seconds each read waits for a new event, 0 to 25.
            as_owner: Use the owner key's route.
            on_head: Called with each newly kept head, or ``None``.
            after_event_hash: The ``event_hash`` of event ``after``, as you
                saved it with that sequence, or ``None``. Until an event is
                handled in this call it stands for the last event handled,
                so a follower resuming at the feed's end keeps the head it
                is served; without it, no head is kept until an event is
                handled. 64 lowercase hex characters; ``None`` or empty
                gives none, and anything else raises ``ValidationError``
                before anything is sent.

        Raises:
            ValidationError: For a bad ``after``, ``wait``, ``as_owner``,
                ``on_head`` or ``after_event_hash``.
            VerdifaxError: Any error a read raises, or a page that would
                skip or repeat an event, with ``last_sequence`` set to the
                last sequence read (pass it as ``after`` to go on) and
                ``head`` to the head kept.
        """
        follow_request(after, wait, as_owner, on_head, after_event_hash)

        def read_page(place: int) -> dict[str, Any]:
            return self._read_signals(signals_request(place, None, wait, as_owner, self.timeout))

        source = f"GET {signals_path(as_owner)}"
        return SignalFollower(
            read_page, after, wait, source, on_head=on_head, after_event_hash=after_event_hash
        )

    def create_feed_key(self, name: str, expires_at: Optional[str] = None) -> dict[str, Any]:
        """Create a feed key in the account with ``POST /account/feed-keys``.

        Needs the account's owner key. A feed key reads the account's feed
        with :meth:`get_signals` and :meth:`follow_signals`, and nothing else.

        Args:
            name: The key's name. At most 200 bytes.
            expires_at: Optional cutoff, RFC 3339.

        Returns:
            The key with ``secret``, which is shown this once, ``id``,
            ``name``, ``hint``, ``tier`` and ``account_id``.

        Raises:
            ValidationError: If ``name`` is empty, or ``expires_at`` is not a
                ``str``, before anything is sent.
        """
        return self._send_json("POST", FEED_KEYS_PATH, feed_key_body(name, expires_at))

    def revoke_feed_key(self, id: int) -> dict[str, Any]:
        """Revoke a feed key with ``DELETE /account/feed-keys/{id}``.

        Needs the account's owner key.

        Raises:
            ValidationError: If ``id`` is not a positive integer.
            APIError: For a non-2xx response, for example 404 if ``id`` is not
                a feed key of the account.
        """
        return self._send_json("DELETE", feed_key_path(id))

    def create_webhook(
        self, url: str, types: Optional[Sequence[str]] = None, account_id: Optional[str] = None
    ) -> dict[str, Any]:
        """Subscribe a webhook with ``POST /account/webhooks``.

        Needs the account's owner key, and a client whose ``signing_key`` is
        the owner key's request key. Each event of the named kinds is sent to
        ``url``, signed under the Standard Webhooks scheme; check each
        delivery with :func:`verdifax.verify_webhook`. A delivery is a copy:
        the pull feed and the public log are the record.

        From verifier v0.35.0's server release on, the subscription is added
        only with its record in the account's feed, an ``account.changed``
        event ``webhook.subscribed`` signed by the owner's request key, which
        seals :func:`webhook_value`: the SHA-256 of ``url``, never the
        address, and the kinds. Verdifax, which never holds that key, cannot
        add a destination for the account's events. The new subscription
        receives that event first.

        Args:
            url: An ``https://`` address, exactly as the server stores it:
                the signature covers its SHA-256, and the server refuses
                another form with a 400 naming the stored one.
            types: Signal kinds, each at most once. ``None`` or an empty list
                takes every kind.
            account_id: The account's label, such as ``account-7``. Without
                it the client reads it from ``GET /account`` first.

        Returns:
            The subscription with ``secret`` (``whsec_`` and base64), which is
            shown this once, ``id``, ``url``, ``types``, ``created_at``,
            ``hint`` and ``account_change``, the sealed record, checked: it
            must carry the change, the value, ``decided_by`` ``owner`` and the
            owner's signature sent, with this client's public key.

        Raises:
            ValidationError: If ``url`` does not start ``https://``, ``types``
                is not a list of distinct signal kinds, or this client has no
                ``signing_key``, before anything is sent.
            VerdifaxError: If the answer's record does not carry what was sent.
            APIError: For a non-2xx response: 400 for an address or type the
                server refuses or a signature it does not accept, 409 when the
                account holds ten already, 503 when the deployment has no KMS
                key.
        """
        key = refuse_unsigned_owner_change(self._signing_key, "create_webhook")
        webhook_body(url, types)
        account = self._owner_account(account_id)
        body = signed_webhook_body(key, account, url, types)
        answer = self._send_json("POST", WEBHOOKS_PATH, body)
        return webhook_change_answer(
            answer, body, WEBHOOK_SUBSCRIBED, webhook_value(body["url"], body["types"]), key
        )

    def list_webhooks(self) -> dict[str, Any]:
        """The account's webhooks, without their secrets, from ``GET /account/webhooks``."""
        return self._get_json(WEBHOOKS_PATH)

    def delete_webhook(self, id: int, account_id: Optional[str] = None) -> dict[str, Any]:
        """Delete a webhook with ``DELETE /account/webhooks/{id}``.

        Needs the account's owner key, and a client whose ``signing_key`` is
        the owner key's request key. The client reads the subscription from
        :meth:`list_webhooks` and signs ``webhook.deleted`` over its
        :func:`webhook_value`; the removal is sealed in the account's feed,
        and the removed subscription is not sent that event.

        Args:
            id: The webhook's id.
            account_id: The account's label, such as ``account-7``. Without
                it the client reads it from ``GET /account`` first.

        Returns:
            The server's object: ``ok``, ``id``, ``deleted`` and
            ``account_change``, the sealed record, checked as
            :meth:`create_webhook` checks it.

        Raises:
            ValidationError: If ``id`` is not a positive integer, or this
                client has no ``signing_key``.
            VerdifaxError: If the account holds no live webhook with this id,
                or the answer's record does not carry what was sent.
            APIError: For a non-2xx response.
        """
        path = webhook_path(id)
        key = refuse_unsigned_owner_change(self._signing_key, "delete_webhook")
        account = self._owner_account(account_id)
        body, value = webhook_end_body(key, account, find_webhook(self.list_webhooks(), id))
        answer = self._send_json("DELETE", path, body)
        return webhook_change_answer(answer, body, WEBHOOK_DELETED, value, key)

    def list_webhook_deliveries(self, id: int, limit: Optional[int] = None) -> dict[str, Any]:
        """A webhook's delivery log from ``GET /account/webhooks/{id}/deliveries``.

        Args:
            id: The webhook's id.
            limit: At most this many deliveries, 1 to 500. The server's
                default is 50.

        Returns:
            The server's object: ``ok``, ``webhook_id`` and ``deliveries``,
            each with ``sequence``, ``status``, ``attempts``,
            ``last_status_code``, ``last_error`` and ``created_at``.

        Raises:
            ValidationError: If ``id`` is not a positive integer or ``limit``
                is not 1 to 500, before anything is sent.
        """
        path, params = deliveries_request(id, limit)
        return self._get_json(path, params or None)

    def get_failure_receipt(self, run_id: int) -> dict[str, Any]:
        """The sealed failure receipt of a run that failed with a server error.

        Calls ``GET /runs/{run_id}/failure-receipt`` with a member key.

        Returns:
            The receipt document: ``ok``, ``run_id``, ``failure_receipt`` and,
            when present, ``receipt_anchor`` and ``receipt_context``.

        Raises:
            ValidationError: If ``run_id`` is not a positive integer.
            APIError: For a non-2xx response, for example 404 for a failed run
                from before failure receipts.
        """
        return self._get_json(failure_receipt_path(run_id))

    def admin_create_account(
        self, name: str, tier: Optional[str] = None, expires_at: Optional[str] = None
    ) -> dict[str, Any]:
        """Create an account and its first owner key with ``POST /admin/accounts``.

        Args:
            name: The account's name.
            tier: ``trial`` (the server's default) or ``production``.
            expires_at: Optional cutoff for the owner key, RFC 3339 or
                ``YYYY-MM-DD``.

        Returns:
            The server's object: ``ok``, ``account`` (as :meth:`get_account`)
            and ``owner_key`` (as :meth:`create_account_key`, with its
            ``secret`` shown this once).
        """
        body = admin_account_body(name, tier, expires_at)
        return self._send_json("POST", "/admin/accounts", body)

    def admin_list_accounts(self) -> list[dict[str, Any]]:
        """List every account with its key counts, from ``GET /admin/accounts``."""
        return admin_accounts(self._get_json("/admin/accounts"))

    def admin_create_key(self, name: str, account_id: Optional[int] = None) -> dict[str, Any]:
        """Create an API key. The response holds its secret once.

        Args:
            name: The key's name.
            account_id: Optional number of an existing account (``7`` for
                ``account-7``) to put this customer key in. Without it the
                key gets an account of its own. A key never changes account.

        Raises:
            ValidationError: If ``name`` is empty or ``account_id`` is not a
                positive integer.
        """
        return self._send_json("POST", "/admin/keys", admin_key_body(name, account_id))

    def admin_list_keys(self) -> list[dict[str, Any]]:
        """List the API keys in the deployment, without their secrets."""
        body = self._get_json("/admin/keys")
        keys: list[dict[str, Any]] = body.get("keys") or []
        return keys

    def admin_revoke_key(self, key_id: int) -> None:
        """Revoke an API key by id."""
        validate_positive_id(key_id, "key_id")
        self._send_json("DELETE", f"/admin/keys/{key_id}")

    def admin_clear_request_key(self, key_id: int) -> dict[str, Any]:
        """Clear the request key of an API key whose holder lost it."""
        validate_positive_id(key_id, "key_id")
        return self._send_json("DELETE", f"/admin/keys/{key_id}/request-key")

    def admin_delete_run(self, run_id: int) -> dict[str, Any]:
        """Delete one record as Verdifax with ``POST /admin/runs/{id}/delete``.

        Needs a Verdifax admin key. The deletion is sealed in the feed of the
        record's account as a ``run.deleted`` event decided by Verdifax. The
        server refuses it (409) while the account's owner blocks Verdifax
        deletion, for a public record until it is withdrawn, and for a run
        that belongs to no account.

        Returns:
            The server's object: ``ok``, ``run_id``, ``deleted`` and
            ``run_deletion``, the sealed tombstone.

        Raises:
            ValidationError: If ``run_id`` is not a positive integer.
            APIError: For a non-2xx response. It is not retried.
        """
        return admin_run_deletion_answer(self._send_json("POST", admin_run_deletion_path(run_id)))

    def admin_replace_owner_key(self, account_id: int) -> dict[str, Any]:
        """Start replacing a lost owner key with ``POST /admin/accounts/{id}/owner-key/replace``.

        Needs a Verdifax admin key, on the owner's written request. The
        server seals the request in the account's feed as an
        ``account.changed`` event decided by Verdifax, and emails a one-time
        link, which works for 72 hours, to the address of the access request
        that made the account. Verdifax never sees the new key: it is made
        when the owner opens the link. The server refuses it (409) while the
        owner blocks replacement, and for an account with no address on file.

        Args:
            account_id: The account's number, ``7`` for ``account-7``, as
                :meth:`admin_list_accounts` lists it.

        Returns:
            The server's object: ``ok``, ``account_id``, ``claim_expires``,
            ``account_change`` and ``email``. It never holds the link or a key.

        Raises:
            ValidationError: If ``account_id`` is not a positive integer.
            APIError: For a non-2xx response. It is not retried.
        """
        return self._send_json("POST", admin_owner_key_replacement_path(account_id))

    def admin_stop_account(
        self,
        account_id: int,
        signoffs: str = "accept",
        webhooks: str = "continue",
        reason: Optional[str] = None,
    ) -> dict[str, Any]:
        """Place Verdifax's own stop on an account with ``POST /admin/accounts/{id}/stop``.

        Needs a Verdifax admin key. It is sealed in the account's feed as
        ``account.stopped`` decided by ``verdifax_admin``, and Verdifax lifts
        only its own stop. The server refuses it (409) while the owner blocks
        Verdifax stops (the ``verdifax-stop`` setting).

        Args:
            account_id: The account's number, ``7`` for ``account-7``.
            signoffs: ``accept`` or ``refuse``.
            webhooks: ``continue`` or ``pause``.
            reason: Optional text of at most 1000 bytes; only its SHA-256 is
                sealed.

        Raises:
            ValidationError: For a bad id, scope or reason.
            VerdifaxError: If the sealed record does not carry what was sent.
            APIError: For a non-2xx response. It is not retried.
        """
        path = admin_stop_path(account_id, "stop")
        scope = stop_scope(signoffs, webhooks)
        text = _reason(reason)
        answer = self._send_json("POST", path, stop_body(scope[0], scope[1], text))
        return stop_answer(
            answer, action="stop", decided_by=DECIDED_BY_VERDIFAX, reason=text, scope=scope
        )

    def admin_resume_account(
        self, account_id: int, lifts_sequence: Optional[int] = None, reason: Optional[str] = None
    ) -> dict[str, Any]:
        """Lift Verdifax's own stop with ``POST /admin/accounts/{id}/resume``.

        Needs a Verdifax admin key. It never lifts the owner's stop. Without
        ``lifts_sequence`` the server lifts Verdifax's standing stop; with it,
        it must be that stop's feed place.

        Raises:
            ValidationError: For a bad id, place or reason.
            VerdifaxError: If the sealed record does not carry what was sent.
            APIError: For a non-2xx response, for example 409 when no
                Verdifax stop stands. It is not retried.
        """
        path = admin_stop_path(account_id, "resume")
        if lifts_sequence is not None:
            validate_positive_id(lifts_sequence, "lifts_sequence")
        text = _reason(reason)
        answer = self._send_json("POST", path, resume_body(lifts_sequence, text))
        return stop_answer(
            answer,
            action="resume",
            decided_by=DECIDED_BY_VERDIFAX,
            reason=text,
            lifts_sequence=lifts_sequence,
        )

    def admin_erase(
        self,
        run_id: int,
        field_path: str,
        ciphertext_hash: str,
        dsar_reference: Optional[str] = None,
    ) -> dict[str, Any]:
        """Shred one field and return its sealed deletion receipt."""
        body = admin_erase_body(run_id, field_path, ciphertext_hash, dsar_reference)
        out = self._send_json("POST", "/admin/erase", body)
        return answer_object(out, "deletion_receipt", "POST /admin/erase")

    def attest_claude_response(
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
        """Same as :func:`verdifax.attest_claude_response` with this client."""
        return self.attest(
            program_id=program_id,
            route_id=route_id,
            registry_record_hash=registry_record_hash,
            job=job,
            policy_context=policy_context,
            expected_policy_hash=expected_policy_hash,
            **provider_attest_args("anthropic", prompt, response, govern),
        )

    def attest_openai_response(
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
        """Same as :func:`verdifax.attest_openai_response` with this client."""
        return self.attest(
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
    def _build_execute_body(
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
    ) -> dict[str, Any]:
        validate_hex64(program_id, "program_id")
        validate_hex64(registry_record_hash, "registry_record_hash")
        validate_route_id(route_id)
        refuse_origin_hashes(request_substance)
        payload_text, payload_b64 = normalize_payload(payload)
        if not payload_text and not payload_b64:
            raise ValidationError(
                "payload must not be empty: the server needs payload or payload_text"
            )
        # If the caller supplied an attested_context block, auto-derive the
        # `attested` boolean from field presence (matching the orchestrator's
        # convention) so callers don't have to remember to set it.
        if attested_context is not None:
            if not isinstance(attested_context, AttestedContext):
                raise ValidationError(
                    "attested_context must be an AttestedContext, got "
                    f"{type(attested_context).__name__}; build one with "
                    "AttestedContext(**fields)"
                )
            attested_context = attested_context.with_auto_attested()
            check_client_fields(attested_context.model_dump())
        request = ExecuteRequest(
            payload_text=payload_text or None,
            payload=payload_b64 or None,
            program_id=program_id,
            route_id=route_id,
            registry_record_hash=registry_record_hash,
            attested_context=attested_context,
            reproducibility_context=(
                None
                if reproducibility_context is None
                else reproducibility_block(reproducibility_context)
            ),
            ai_output_text=ai_output_text or None,
            request_substance=request_substance,
            authorization_chain=authorization_chain,
            regulatory_scaffolding=regulatory_scaffolding,
            causal_graph=causal_graph,
            job=job_block(job),
        )
        body = request.model_dump_request()
        body["policy_context"] = policy_context
        body["expected_policy_hash"] = expected_policy_hash
        return apply_policy_fields(body)


__all__ = [
    "DEFAULT_BASE_URL",
    "DEFAULT_TIMEOUT",
    "VERIFY_UNSUPPORTED_MESSAGE",
    "VerdifaxClient",
    "env_base_url",
]
