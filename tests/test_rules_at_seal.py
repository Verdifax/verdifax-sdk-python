"""SDK 1.23: a ``run.sealed`` feed entry that carries ``rules_at_seal`` is read as sent.

The records are the server's own, from ``run-sealed-rules-at-seal-vector.json``
(the server's file, copied unchanged). Requests go to ``httpx.MockTransport``,
so nothing reaches the network.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from tests.test_jobs import sync_client

VECTOR = json.loads(
    (Path(__file__).parent / "run-sealed-rules-at-seal-vector.json").read_text(encoding="utf-8")
)
# The vector's records that carry the field: one without program_record, one with it.
WITH_RULES = [case for case in VECTOR["records"] if "rules_at_seal" in case["record"]]


def test_the_vector_holds_one_record_with_program_record_and_one_without():
    assert [("program_record" in case["record"]["rules_at_seal"]) for case in WITH_RULES] == [
        False,
        True,
    ]


@pytest.mark.parametrize("case", WITH_RULES, ids=lambda c: c["name"])  # type: ignore[no-any-return]
def test_a_run_sealed_entry_with_rules_at_seal_is_read_as_sent(case: dict[str, Any]):
    record = case["record"]
    sequence = record["signal"]["signal_sequence"]
    served = {
        "id": f"account-7/{sequence}",
        "type": "com.verdifax.run.sealed",
        "data": {"kind": "run.sealed", "sequence": sequence, "entry": record},
    }
    answer = {"events": [served], "next_after": sequence, "newest": sequence}
    raw = json.dumps(answer)
    got = sync_client(lambda request: httpx.Response(200, text=raw)).get_signals()
    assert got == answer
    entry = got["events"][0]["data"]["entry"]
    assert entry == record
    assert entry["rules_at_seal"] == record["rules_at_seal"]
    assert list(entry) == list(record)
    # Saved again, the page is the bytes the server sent.
    assert json.dumps(got) == raw
