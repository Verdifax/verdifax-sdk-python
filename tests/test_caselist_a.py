"""Case list group A (business-records/case-list/A-record-core.md).

Nothing reaches the network: httpx.MockTransport only.
"""

from __future__ import annotations


import httpx

from verdifax import AsyncVerdifaxClient, VerdifaxClient, VerifyResponse

H = "c" * 64

# The answers GET /runs/{id}/verify gives for a refused run, in the shape
# the server writes them (orchestrator internal/api/server.go handleVerifyRun
# and manifest_dispatch.go noManifestReason): a refused or halted run
# verifies its partial manifest (A-era-10 fixed in the batch), and a refusal
# for missing attested fields has no manifest and says so.
REFUSED_VERIFIED = {
    "ok": True,
    "verified": True,
    "manifest_hash": H,
    "recomputed_hash": H,
    "verification_at": "2026-12-08T04:00:00.123456789Z",
    "verification_kind": "manifest-self-seal",
    "formula_version": "v1.11 (fired rule id hash)",
    "dcae_engine_hint": {"available_at": "POST /dcae/verify", "engine_version": "dcae-v1"},
}
GAP_NO_MANIFEST = {
    "ok": True,
    "verified": False,
    "reason": "the run was refused before it ran, because the request did not declare the attested fields "
    "the policy requires; it sealed no manifest, and its receipt at GET /runs/{id}/attestation-gap-receipt "
    "is checked with verdifax-verify",
    "manifest_hash": H,
}
REFUSED_NOT_VERIFIED = dict(REFUSED_VERIFIED, verified=False, recomputed_hash="0" * 64)


def _answer(body: dict, seen: list):
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json=body)

    return handler


def test_case_a_qs05_verify_run_on_a_refused_run_returns_what_the_server_says():
    """A-qs-05: verify_run() on a refused run returns the server's answer
    unchanged, whatever it is: verified true, verified false with a reason,
    or verified false with a recomputed hash."""
    for body in (REFUSED_VERIFIED, GAP_NO_MANIFEST, REFUSED_NOT_VERIFIED):
        seen: list = []
        client = VerdifaxClient(
            base_url="http://test.invalid",
            api_key="k",
            transport=httpx.MockTransport(_answer(body, seen)),
        )
        result = client.verify_run(5)
        assert seen[0].method == "GET" and seen[0].url.path == "/runs/5/verify"
        assert isinstance(result, VerifyResponse)
        assert result.verified is body["verified"]
        assert result.manifest_hash == body["manifest_hash"]
        assert result.recomputed_hash == body.get("recomputed_hash")
        assert result.formula_version == body.get("formula_version")
        assert result.reason == body.get("reason")


async def test_case_a_qs05_async_verify_run_on_a_refused_run_returns_what_the_server_says():
    """A-qs-05, the async client."""

    async def run(body: dict) -> VerifyResponse:
        seen: list = []
        async with AsyncVerdifaxClient(
            base_url="http://test.invalid",
            api_key="k",
            transport=httpx.MockTransport(_answer(body, seen)),
        ) as client:
            return await client.verify_run(5)

    for body in (REFUSED_VERIFIED, GAP_NO_MANIFEST):
        result = await run(body)
        assert result.verified is body["verified"]
        assert result.reason == body.get("reason")
        assert result.recomputed_hash == body.get("recomputed_hash")
