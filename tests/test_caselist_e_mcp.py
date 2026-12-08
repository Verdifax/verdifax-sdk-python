"""Case list E (group e_mcp), MCP connector: Integration pages.

Each test runs the SDK call an integration page shows against a local
stand-in orchestrator on 127.0.0.1 (never api.verdifax.com, never a model).
The third-party libraries the pages use (openai, langchain, boto3,
huggingface_hub, transformers) are replaced by small fakes shaped like their
answers, so only the Verdifax side of each example runs.

IDs: E-int-19, E-int-20, E-int-24, E-int-25, E-int-26, E-int-29, E-int-30,
E-int-31.
"""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest

import verdifax
from tests.conftest import make_execute_response

REPO = Path(__file__).resolve().parent.parent
KEY = "vfx_member_caselist_e_mcp_key"


class _StandIn:
    """A local orchestrator stand-in that records every request it gets.

    Each POST /execute answers a full success body with a new manifest hash,
    as the real server seals a fresh admission clock and nonce per run.
    """

    def __init__(self) -> None:
        self.requests: list[dict] = []
        stand_in = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):  # keep test output quiet
                pass

            def do_POST(self):  # noqa: N802 (http.server name)
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length) or b"null")
                stand_in.requests.append(
                    {
                        "method": "POST",
                        "path": self.path,
                        "headers": dict(self.headers),
                        "body": body,
                    }
                )
                n = len(stand_in.requests)
                answer = json.dumps(make_execute_response(manifest_hash=f"{n:064x}")).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(answer)))
                self.end_headers()
                self.wfile.write(answer)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def executes(self) -> list[dict]:
        return [r for r in self.requests if r["path"] == "/execute"]


@pytest.fixture()
def stand_in(monkeypatch):
    # The pages' variables only: nothing else from the developer's shell.
    for name in list(os.environ):
        if name.startswith("VERDIFAX_"):
            monkeypatch.delenv(name, raising=False)
    with _StandIn() as s:
        monkeypatch.setenv("VERDIFAX_API_URL", s.url)
        monkeypatch.setenv("VERDIFAX_API_KEY", KEY)
        yield s


IDS = dict(program_id="a" * 64, registry_record_hash="b" * 64)


def test_case_e_int_19_module_level_attest_reads_api_url_and_key(stand_in):
    """E-int-19: verdifax.attest reads VERDIFAX_API_URL and VERDIFAX_API_KEY."""
    receipt = verdifax.attest(payload="hello", route_id="claude-v1", **IDS)
    sent = stand_in.executes()
    assert len(sent) == 1, stand_in.requests
    assert sent[0]["headers"].get("X-Verdifax-Key") == KEY
    assert sent[0]["body"]["payload_text"] == "hello"
    assert receipt.manifest_hash == f"{1:064x}"


def test_case_e_int_20_openai_stream_sealed_once_after_the_stream(stand_in):
    """E-int-20: a streamed response is sealed once, with the joined text."""
    # Events shaped like openai's chat.completions stream chunks; one has no
    # content, as the first and last chunks of a real stream do.
    deltas = [None, "Cate", "gory: ", "billing", None]
    stream = [
        SimpleNamespace(choices=[SimpleNamespace(delta=SimpleNamespace(content=d))]) for d in deltas
    ]
    prompt = "Classify this support ticket..."

    chunks = []
    for event in stream:
        if event.choices[0].delta.content:
            chunks.append(event.choices[0].delta.content)
        assert stand_in.executes() == [], "nothing is sealed while the stream runs"
    output = "".join(chunks)
    verdifax.attest_openai_response(
        prompt=prompt, response=output, route_id="openai-stream-v1", **IDS
    )

    sent = stand_in.executes()
    assert len(sent) == 1
    payload = json.loads(sent[0]["body"]["payload_text"])
    assert payload == {"prompt": prompt, "provider": "openai", "response": "Category: billing"}


def test_case_e_int_24_langchain_runnable_seals_each_call(stand_in):
    """E-int-24: the page's attest_step seals one record per chain call."""
    answers = iter(["Yes, a human must review it.", "No."])

    def chain(inputs: dict) -> str:  # stands in for prompt | model | parser
        return next(answers)

    # The page's first pattern: invoke, then attest q/a.
    question = "Does an AI-generated denial letter need to be human-reviewed under HIPAA?"
    output = chain({"question": question})
    verdifax.attest(payload=f"q:{question}\na:{output}", route_id="langchain-compliance-v1", **IDS)

    # The page's reusable step, run as RunnableLambda would run it.
    def attest_step(payload: dict) -> dict:
        receipt = verdifax.attest(
            payload=str(payload["output"]),
            program_id=payload["program_id"],
            route_id=payload["route_id"],
            registry_record_hash=payload["registry_record_hash"],
        )
        return {**payload, "manifest_hash": receipt.manifest_hash}

    result = attest_step(
        {
            "output": chain({"question": "..."}),
            "program_id": "a" * 64,
            "route_id": "langchain-v1",
            "registry_record_hash": "b" * 64,
        }
    )
    sent = stand_in.executes()
    assert len(sent) == 2, "one record per call"
    assert sent[0]["body"]["payload_text"] == f"q:{question}\na:Yes, a human must review it."
    assert sent[1]["body"]["payload_text"] == "No."
    assert sent[1]["body"]["route_id"] == "langchain-v1"
    assert result["output"] == "No." and result["manifest_hash"] == f"{2:064x}"


def test_case_e_int_25_langgraph_terminal_node_seals_the_transcript_once(stand_in):
    """E-int-25: attest at the graph's terminal node: one record, whole transcript."""
    transcript = [
        "user: refund order 1182?",
        "agent: tool lookup_order(1182) -> shipped",
        "agent: tool refund(1182) -> ok",
        "agent: refunded",
    ]
    verdifax.attest(payload="\n".join(transcript), route_id="langgraph-agent-v1", **IDS)
    sent = stand_in.executes()
    assert len(sent) == 1
    assert sent[0]["body"]["payload_text"] == "\n".join(transcript)


def test_case_e_int_26_bedrock_response_sealed_as_one_record(stand_in):
    """E-int-26: the Bedrock example seals one record with model, prompt and response."""
    prompt = "Summarize this benefits-eligibility determination..."
    resp = {
        "body": io.BytesIO(
            json.dumps({"content": [{"type": "text", "text": "Eligible: yes"}]}).encode()
        )
    }
    payload = json.loads(resp["body"].read())
    output = payload["content"][0]["text"]
    verdifax.attest(
        payload=f"model:claude-sonnet-4-6\nprompt:{prompt}\nresponse:{output}",
        route_id="bedrock-eligibility-v1",
        **IDS,
    )
    sent = stand_in.executes()
    assert len(sent) == 1
    assert (
        sent[0]["body"]["payload_text"]
        == f"model:claude-sonnet-4-6\nprompt:{prompt}\nresponse:Eligible: yes"
    )
    assert sent[0]["body"]["route_id"] == "bedrock-eligibility-v1"


def test_case_e_int_29_hugging_face_outputs_sealed_one_record_each(stand_in):
    """E-int-29: the hosted and local Hugging Face examples each seal one record."""
    prompt = "Translate to French: 'Verifiable AI for regulated industries.'"
    output = "L'IA vérifiable pour les industries réglementées."
    verdifax.attest(
        payload=f"prompt:{prompt}\nresponse:{output}", route_id="hf-llama-translate-v1", **IDS
    )
    text = "I love how transparent this audit trail is."
    result = {"label": "POSITIVE", "score": 0.99987}
    verdifax.attest(
        payload=f"text:{text}\nlabel:{result['label']}\nscore:{result['score']:.6f}",
        route_id="hf-distilbert-sst2-v1",
        **IDS,
    )
    sent = stand_in.executes()
    assert len(sent) == 2
    assert sent[0]["body"]["payload_text"] == f"prompt:{prompt}\nresponse:{output}"
    assert sent[1]["body"]["payload_text"] == f"text:{text}\nlabel:POSITIVE\nscore:0.999870"


def _github_actions_step(stand_in, tmp_path, output_text: str) -> str:
    """Runs the page's 'Attest the evaluation' step script as the runner would."""
    eval_output = tmp_path / "eval-output.txt"
    eval_output.write_text(output_text)
    script = f"""
import verdifax
with open({str(eval_output)!r}) as f:
    receipt = verdifax.attest(
        payload=f.read(),
        program_id={'a' * 64!r},
        route_id='ci-release',
        registry_record_hash={'b' * 64!r},
    )
    print(receipt.manifest_hash)
"""
    env = {k: v for k, v in os.environ.items() if not k.startswith("VERDIFAX_")}
    env.update({"VERDIFAX_API_URL": stand_in.url, "VERDIFAX_API_KEY": KEY, "PYTHONPATH": str(REPO)})
    done = subprocess.run(
        [sys.executable, "-c", script], env=env, capture_output=True, text=True, timeout=60
    )
    assert done.returncode == 0, done.stderr
    return done.stdout.strip()


def test_case_e_int_30_github_actions_client_from_secrets(stand_in, tmp_path):
    """E-int-30: the workflow step builds its client from VERDIFAX_API_URL and VERDIFAX_API_KEY."""
    printed = _github_actions_step(stand_in, tmp_path, "accuracy=0.93\n")
    sent = stand_in.executes()
    assert len(sent) == 1
    assert sent[0]["headers"].get("X-Verdifax-Key") == KEY
    assert sent[0]["body"]["payload_text"] == "accuracy=0.93\n"
    assert sent[0]["body"]["route_id"] == "ci-release"
    assert printed == f"{1:064x}"


def test_case_e_int_31_github_actions_new_run_per_build(stand_in, tmp_path):
    """E-int-31: re-running the same evaluation is a new run with the hash its server seals.

    The SDK side: each build sends its own POST /execute (nothing is reused or
    cached) and prints the manifest hash that run's answer carries. The hash
    differing per run is the server's fresh admission clock and nonce, which
    the stand-in imitates.
    """
    first = _github_actions_step(stand_in, tmp_path, "accuracy=0.93\n")
    second = _github_actions_step(stand_in, tmp_path, "accuracy=0.93\n")
    sent = stand_in.executes()
    assert len(sent) == 2, "each build is its own run"
    assert sent[0]["body"] == sent[1]["body"], "the same evaluation sends the same request"
    assert first != second and (first, second) == (f"{1:064x}", f"{2:064x}")
